//! Multi-source HTTPS hot-update client (Cloudflare Pages custom domain `dl.alienware.eu.org` ->
//! optional user CNAME mirror -> GitHub Releases fallback) with streaming SHA-256 + NIST FIPS 204
//! ML-DSA-65 verification and anti-rollback state persistence.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{embedded_pq_pubkey_b64, hex_encode_lower, parse_pq_public_key, pq_pubkey_fingerprint_hex};
use crate::manifest::{
    DEFAULT_GITHUB_REPO, DEFAULT_UPDATE_BASE_URL, MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES,
    PlatformUpdateAsset, UpdateManifest, VersionDisposition, current_platform_key,
    ensure_strict_upgrade_allowed, evaluate_version_upgrade, parse_normalized_semver,
};
use crate::url_guard::{
    normalize_base_url_with_test_flag, normalize_https_base_url, url_host_label,
    validate_download_url,
};

fn default_true() -> bool {
    true
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub use crate::installer::default_update_config_dir;
use crate::installer::atomic_write_json_0600;

/// User-configurable hot-update preferences persisted to `~/.apusdesk/update_settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedUpdateSettings {
    /// Optional preferred HTTPS CNAME / mirror base URL (e.g. `https://cdn.example.com`).
    /// When empty, uses `https://dl.alienware.eu.org` primary + GitHub Releases fallback.
    #[serde(default)]
    pub custom_mirror_base_url: String,
    /// Whether to silently check for updates once after GUI startup.
    #[serde(default = "default_true")]
    pub auto_check_on_startup: bool,
}

impl Default for PersistedUpdateSettings {
    fn default() -> Self {
        Self {
            custom_mirror_base_url: String::new(),
            auto_check_on_startup: true,
        }
    }
}

impl PersistedUpdateSettings {
    pub fn validated(mut self) -> Result<Self> {
        let trimmed = self.custom_mirror_base_url.trim();
        if trimmed.is_empty() {
            self.custom_mirror_base_url.clear();
        } else {
            self.custom_mirror_base_url = normalize_https_base_url(trimmed)?;
        }
        Ok(self)
    }
}

/// Anti-rollback state persisted to `~/.apusdesk/update_state.json`.
///
/// `highest_seen_version` is ONLY advanced AFTER a manifest passes NIST FIPS 204 ML-DSA-65
/// signature verification, preventing unauthenticated version-inflation DoS attacks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedUpdateState {
    #[serde(default)]
    pub highest_seen_version: Option<String>,
    #[serde(default)]
    pub last_checked_unix_ms: u64,
}

pub fn load_update_settings_in(cfg_dir: &Path) -> PersistedUpdateSettings {
    let path = cfg_dir.join("update_settings.json");
    let Ok(bytes) = fs::read(path) else {
        return PersistedUpdateSettings::default();
    };
    serde_json::from_slice::<PersistedUpdateSettings>(&bytes)
        .ok()
        .and_then(|s| s.validated().ok())
        .unwrap_or_default()
}

pub fn save_update_settings_in(cfg_dir: &Path, settings: &PersistedUpdateSettings) -> Result<PersistedUpdateSettings> {
    let clean = settings.clone().validated()?;
    atomic_write_json_0600(&cfg_dir.join("update_settings.json"), &clean)?;
    Ok(clean)
}

pub fn load_update_state_in(cfg_dir: &Path) -> PersistedUpdateState {
    let path = cfg_dir.join("update_state.json");
    let Ok(bytes) = fs::read(path) else {
        return PersistedUpdateState::default();
    };
    serde_json::from_slice::<PersistedUpdateState>(&bytes).unwrap_or_default()
}

pub fn save_update_state_in(cfg_dir: &Path, state: &PersistedUpdateState) -> Result<()> {
    atomic_write_json_0600(&cfg_dir.join("update_state.json"), state)
}

/// Summary returned to UI / CLI when checking for updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckReport {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub published_at: String,
    pub notes: String,
    pub platform: String,
    pub artifact: Option<String>,
    pub download_size: Option<u64>,
    pub sha256: Option<String>,
    pub source_url: String,
    pub source_label: String,
    pub signature_algorithm: String,
    pub pubkey_fingerprint_short: String,
    pub message: String,
}

/// Live progress payload emitted to the GUI during hot-update download & self-replacement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgressEvent {
    /// `"checking"` | `"downloading"` | `"verifying"` | `"installing"` | `"restarting"` | `"error"`
    pub phase: String,
    pub source_label: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub message: String,
}

/// Verified update session cached in Rust backend memory so `install_app_update` never trusts
/// URLs or version numbers supplied by the WebView.
#[derive(Debug, Clone)]
pub struct VerifiedPendingUpdate {
    pub manifest: UpdateManifest,
    pub platform_key: String,
    pub asset: PlatformUpdateAsset,
    pub manifest_source_url: String,
}

/// Configuration for `HotUpdateClient`.
#[derive(Debug, Clone)]
pub struct UpdateClientConfig {
    pub current_version: String,
    pub platform_key: String,
    pub trusted_pubkey_b64: String,
    pub primary_base_url: String,
    pub custom_mirror_base_url: Option<String>,
    pub github_repo: Option<String>,
    pub config_dir: PathBuf,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub(crate) allow_loopback_http_for_test: bool,
}

impl UpdateClientConfig {
    /// Build production configuration using `env!("CARGO_PKG_VERSION")` (passed by caller),
    /// compiled-in ML-DSA-65 public key, `https://dl.alienware.eu.org`, and GitHub Releases fallback.
    pub fn production(current_version: impl Into<String>, config_dir: PathBuf) -> Result<Self> {
        let settings = load_update_settings_in(&config_dir);
        let pubkey = embedded_pq_pubkey_b64()
            .unwrap_or("")
            .to_string();
        let platform_key = current_platform_key()
            .ok_or_else(|| anyhow!("当前操作系统/架构暂不支持内置二进制热更新"))?
            .to_string();
        let env_base = std::env::var("APUSDESK_UPDATE_BASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let primary_base_url = match env_base {
            Some(raw) => normalize_https_base_url(&raw)?,
            None => DEFAULT_UPDATE_BASE_URL.to_string(),
        };
        let custom_mirror_base_url = if settings.custom_mirror_base_url.trim().is_empty() {
            None
        } else {
            Some(normalize_https_base_url(&settings.custom_mirror_base_url)?)
        };

        Ok(Self {
            current_version: current_version.into(),
            platform_key,
            trusted_pubkey_b64: pubkey,
            primary_base_url,
            custom_mirror_base_url,
            github_repo: Some(DEFAULT_GITHUB_REPO.to_string()),
            config_dir,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(20),
            allow_loopback_http_for_test: false,
        })
    }
}

#[allow(deprecated)]
fn cached_native_rustls_config() -> Result<rustls::ClientConfig> {
    static CACHED: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CACHED.get() {
        return Ok((**cfg).clone());
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut root_store = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = root_store.add(cert);
    }
    ensure!(
        !root_store.is_empty(),
        "无法加载系统原生 TLS 根证书库 ({:?})",
        native.errors
    );

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("初始化 TLS 协议配置失败: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let arc = Arc::new(tls_cfg.clone());
    let _ = CACHED.set(arc);
    Ok(tls_cfg)
}

fn build_http_client(cfg: &UpdateClientConfig) -> Result<reqwest::Client> {
    let tls_cfg = cached_native_rustls_config()?;
    let allow_loopback = cfg.allow_loopback_http_for_test;
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 6 {
            return attempt.error("HTTP 重定向次数过多 (>6)");
        }
        if let Err(e) = validate_download_url(attempt.url().as_str(), allow_loopback) {
            return attempt.error(format!("拦截不安全的重定向目标: {e}"));
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_cfg)
        .redirect(redirect_policy)
        .connect_timeout(cfg.connect_timeout)
        .read_timeout(cfg.read_timeout)
        .user_agent(format!("ApusDesk/{}", cfg.current_version));

    if allow_loopback {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| anyhow!("构建热更新 HTTPS 客户端失败: {e}"))
}

fn push_unique_url(list: &mut Vec<String>, candidate: String) {
    if !list.iter().any(|existing| existing == &candidate) {
        list.push(candidate);
    }
}

pub struct HotUpdateClient {
    cfg: UpdateClientConfig,
    http: reqwest::Client,
}

impl HotUpdateClient {
    pub fn new(cfg: UpdateClientConfig) -> Result<Self> {
        let http = build_http_client(&cfg)?;
        Ok(Self { cfg, http })
    }

    pub fn config(&self) -> &UpdateClientConfig {
        &self.cfg
    }

    /// Ordered candidate URLs for `latest.json`:
    /// 1. User-configured preferred CNAME / mirror (`{custom}/latest.json`)
    /// 2. Built-in Cloudflare Pages custom domain (`https://dl.alienware.eu.org/latest.json`)
    /// 3. GitHub Releases latest fallback (`https://github.com/GeniusZeroTwo/ApusDesk/releases/latest/download/latest.json`)
    pub fn candidate_manifest_urls(&self) -> Result<Vec<String>> {
        let mut urls = Vec::with_capacity(3);
        let allow_test = self.cfg.allow_loopback_http_for_test;

        if let Some(ref mirror) = self.cfg.custom_mirror_base_url
            && !mirror.trim().is_empty()
        {
            let base = normalize_base_url_with_test_flag(mirror, allow_test)?;
            push_unique_url(
                &mut urls,
                validate_download_url(&format!("{base}/latest.json"), allow_test)?,
            );
        }

        if !self.cfg.primary_base_url.trim().is_empty() {
            let base =
                normalize_base_url_with_test_flag(&self.cfg.primary_base_url, allow_test)?;
            push_unique_url(
                &mut urls,
                validate_download_url(&format!("{base}/latest.json"), allow_test)?,
            );
        }

        if let Some(ref repo) = self.cfg.github_repo
            && !repo.trim().is_empty()
        {
            let gh_url = format!(
                "https://github.com/{}/releases/latest/download/latest.json",
                repo.trim()
            );
            push_unique_url(&mut urls, validate_download_url(&gh_url, allow_test)?);
        }

        ensure!(!urls.is_empty(), "未配置任何可用的版本检查更新源");
        Ok(urls)
    }

    /// Ordered candidate download URLs for `asset`:
    /// 1. User-configured preferred CNAME / mirror (`{custom}/releases/v{version}/{artifact}`)
    /// 2. Signed manifest URLs (`https://dl.alienware.eu.org/...`, then GitHub Releases fallback)
    pub fn candidate_asset_urls(
        &self,
        manifest: &UpdateManifest,
        asset: &PlatformUpdateAsset,
    ) -> Result<Vec<String>> {
        let mut urls = Vec::with_capacity(asset.urls.len() + 2);
        let allow_test = self.cfg.allow_loopback_http_for_test;

        if let Some(ref mirror) = self.cfg.custom_mirror_base_url
            && !mirror.trim().is_empty()
        {
            let base = normalize_base_url_with_test_flag(mirror, allow_test)?;
            let mirror_asset = format!(
                "{base}/releases/v{}/{}",
                manifest.version, asset.artifact
            );
            push_unique_url(
                &mut urls,
                validate_download_url(&mirror_asset, allow_test)?,
            );
        }

        for u in &asset.urls {
            push_unique_url(&mut urls, validate_download_url(u, allow_test)?);
        }

        if let Some(ref repo) = self.cfg.github_repo
            && !repo.trim().is_empty()
        {
            let gh_fallback = format!(
                "https://github.com/{}/releases/download/v{}/{}",
                repo.trim(),
                manifest.version,
                asset.artifact
            );
            push_unique_url(&mut urls, validate_download_url(&gh_fallback, allow_test)?);
        }

        ensure!(!urls.is_empty(), "没有可用的更新包下载链接");
        Ok(urls)
    }

    fn header_timeout(&self) -> Duration {
        self.cfg
            .connect_timeout
            .saturating_add(self.cfg.read_timeout)
            .max(Duration::from_secs(1))
    }

    async fn fetch_manifest_bytes(&self, url: &str) -> Result<Vec<u8>> {
        let host = url_host_label(url);
        let resp = tokio::time::timeout(
            self.header_timeout(),
            self.http
                .get(url)
                .header("Cache-Control", "no-cache, no-store, max-age=0")
                .header("Pragma", "no-cache")
                .header("Accept", "application/json")
                .header("Accept-Encoding", "identity")
                .send(),
        )
        .await
        .map_err(|_| anyhow!("HTTPS 握手与响应头超时 ({host})"))?
        .with_context(|| format!("连接失败 ({host})"))?;

        let status = resp.status();
        ensure!(
            status.is_success(),
            "HTTP {} ({})",
            status.as_u16(),
            url_host_label(url)
        );

        if let Some(cl) = resp.content_length() {
            ensure!(
                cl <= MAX_MANIFEST_BYTES as u64,
                "latest.json 响应体积过大 ({cl} bytes > {MAX_MANIFEST_BYTES})"
            );
        }

        let content_encoding = resp
            .headers()
            .get(reqwest::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let mut buf = Vec::with_capacity(4096);
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("读取版本清单数据流中断")?;
            ensure!(
                buf.len().saturating_add(chunk.len()) <= MAX_MANIFEST_BYTES,
                "latest.json 数据流超出最大体积限制 ({MAX_MANIFEST_BYTES} bytes)"
            );
            buf.extend_from_slice(&chunk);
        }
        ensure!(!buf.is_empty(), "latest.json 响应内容为空");

        let is_gzip_encoding = content_encoding
            .split(',')
            .any(|tok| matches!(tok.trim(), "gzip" | "x-gzip"));
        if is_gzip_encoding && buf.starts_with(&[0x1f, 0x8b]) {
            let mut decoder = flate2::read::GzDecoder::new(&buf[..])
                .take((MAX_MANIFEST_BYTES as u64).saturating_add(1));
            let mut decompressed = Vec::with_capacity(4096);
            decoder
                .read_to_end(&mut decompressed)
                .context("解压 gzip 编码的 latest.json 失败")?;
            ensure!(
                decompressed.len() <= MAX_MANIFEST_BYTES,
                "latest.json gzip 解压后超出最大体积限制 ({MAX_MANIFEST_BYTES} bytes)"
            );
            ensure!(!decompressed.is_empty(), "latest.json gzip 解压后内容为空");
            return Ok(decompressed);
        }

        if !content_encoding.is_empty()
            && content_encoding != "identity"
            && !buf.trim_ascii_start().starts_with(b"{")
        {
            bail!(
                "更新源忽略 Accept-Encoding: identity 返回了不支持的压缩编码 ({content_encoding})"
            );
        }

        Ok(buf)
    }

    /// Check for updates across configured sources, verify NIST FIPS 204 ML-DSA-65 signatures,
    /// enforce anti-downgrade & anti-rollback policies, and return `(UpdateCheckReport, Option<VerifiedPendingUpdate>)`.
    pub async fn check_for_updates(
        &self,
    ) -> Result<(UpdateCheckReport, Option<VerifiedPendingUpdate>)> {
        let (_, pk_bytes) = parse_pq_public_key(&self.cfg.trusted_pubkey_b64)?;
        let pk_fp = pq_pubkey_fingerprint_hex(&pk_bytes);
        let pk_fp_short = pk_fp[..12].to_string();

        let (canonical_cur, _cur_ver) = parse_normalized_semver(&self.cfg.current_version)?;
        let mut persisted_state = load_update_state_in(&self.cfg.config_dir);

        let allow_test = self.cfg.allow_loopback_http_for_test;
        let primary_manifest_url = (!self.cfg.primary_base_url.trim().is_empty())
            .then(|| {
                normalize_base_url_with_test_flag(&self.cfg.primary_base_url, allow_test)
                    .and_then(|b| validate_download_url(&format!("{b}/latest.json"), allow_test))
            })
            .transpose()?;
        let custom_manifest_url = self
            .cfg
            .custom_mirror_base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|m| {
                normalize_base_url_with_test_flag(m, allow_test)
                    .and_then(|b| validate_download_url(&format!("{b}/latest.json"), allow_test))
            })
            .transpose()?;
        let has_distinct_custom_and_primary = match (&custom_manifest_url, &primary_manifest_url) {
            (Some(c), Some(p)) => c != p,
            _ => false,
        };

        let manifest_urls = self.candidate_manifest_urls()?;
        let mut errors = Vec::new();
        let mut verified_quad: Option<(UpdateManifest, semver::Version, VersionDisposition, String)> =
            None;
        let mut custom_up_to_date_fallback: Option<(
            UpdateManifest,
            semver::Version,
            VersionDisposition,
            String,
        )> = None;
        let mut stale_newer_fallback: Option<(
            UpdateManifest,
            semver::Version,
            VersionDisposition,
            String,
        )> = None;

        for url in &manifest_urls {
            let host = url_host_label(url);
            match self.fetch_manifest_bytes(url).await {
                Ok(raw_bytes) => match serde_json::from_slice::<UpdateManifest>(&raw_bytes) {
                    Ok(manifest) => match manifest.verify(
                        &self.cfg.trusted_pubkey_b64,
                        self.cfg.allow_loopback_http_for_test,
                    ) {
                        Ok(remote_ver) => {
                            match evaluate_version_upgrade(
                                &canonical_cur,
                                persisted_state.highest_seen_version.as_deref(),
                                &remote_ver,
                            ) {
                                Ok(disp @ VersionDisposition::CurrentIsNewer { .. }) => {
                                    // Do not stop early if an upstream mirror is lagging behind
                                    // our running version; keep probing Cloudflare Pages / GitHub for a newer release.
                                    let replace = stale_newer_fallback
                                        .as_ref()
                                        .is_none_or(|(_, prev_ver, _, _)| &remote_ver > prev_ver);
                                    if replace {
                                        stale_newer_fallback =
                                            Some((manifest, remote_ver, disp, url.clone()));
                                    }
                                }
                                Ok(disp @ VersionDisposition::UpToDate(_))
                                    if has_distinct_custom_and_primary
                                        && custom_manifest_url.as_deref() == Some(url.as_str()) =>
                                {
                                    // A user-configured custom mirror returned `remote == current`;
                                    // still verify against official Cloudflare Pages (`primary_base_url`)
                                    // so a lagging third-party mirror never hides a newly published release,
                                    // without forcing mainland China clients to wait on `github.com` once
                                    // `primary_base_url` confirms `UpToDate`.
                                    custom_up_to_date_fallback =
                                        Some((manifest, remote_ver, disp, url.clone()));
                                }
                                Ok(disp) => {
                                    verified_quad = Some((manifest, remote_ver, disp, url.clone()));
                                    break;
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "热更新源 {host} 版本清单触发防回滚拦截，尝试备用源: {e:#}"
                                    );
                                    errors.push(format!("{host}: {e:#}"));
                                }
                            }
                        }
                        Err(e) => {
                            errors.push(format!("{host}: 签名校验未通过 ({e:#})"));
                        }
                    },
                    Err(e) => {
                        errors.push(format!("{host}: 清单 JSON 解析失败 ({e})"));
                    }
                },
                Err(e) => {
                    errors.push(format!("{host}: {e:#}"));
                }
            }
        }

        let Some((manifest, remote_ver, disposition, winning_url)) = verified_quad
            .or(custom_up_to_date_fallback)
            .or(stale_newer_fallback)
        else {
            bail!(
                "无法从任何更新源获取有效的版本清单：\n{}",
                errors.join("；")
            );
        };

        // Advance `highest_seen_version` ONLY after ML-DSA-65 cryptographic verification succeeds!
        let highest_now = persisted_state
            .highest_seen_version
            .as_deref()
            .and_then(|s| parse_normalized_semver(s).ok().map(|(_, v)| v));
        if highest_now.as_ref().is_none_or(|h| &remote_ver > h) {
            persisted_state.highest_seen_version = Some(remote_ver.to_string());
        }
        persisted_state.last_checked_unix_ms = now_unix_ms();
        let _ = save_update_state_in(&self.cfg.config_dir, &persisted_state);

        let source_label = url_host_label(&winning_url);
        let platform_asset = manifest.platforms.get(&self.cfg.platform_key).cloned();

        let (update_available, pending, message) = match disposition {
            VersionDisposition::UpdateAvailable(ref next_ver) => match platform_asset.clone() {
                Some(asset) => {
                    let pending = VerifiedPendingUpdate {
                        manifest: manifest.clone(),
                        platform_key: self.cfg.platform_key.clone(),
                        asset,
                        manifest_source_url: winning_url.clone(),
                    };
                    (
                        true,
                        Some(pending),
                        format!(
                            "发现新版本 v{next_ver}（ML-DSA-65 后量子签名已校验 · 数据源 {source_label}）"
                        ),
                    )
                }
                None => (
                    false,
                    None,
                    format!(
                        "发现新版本 v{next_ver}，但清单中暂未包含当前平台 ({}) 的更新包",
                        self.cfg.platform_key
                    ),
                ),
            },
            VersionDisposition::UpToDate(ref ver) => (
                false,
                None,
                format!("当前已是最新版本 v{ver}（ML-DSA-65 后量子签名已核验 · {source_label}）"),
            ),
            VersionDisposition::CurrentIsNewer {
                ref current,
                ref remote,
            } => (
                false,
                None,
                format!("当前运行版本 v{current} 高于线上已发布版本 v{remote}（防降级保护已生效）"),
            ),
        };

        let report = UpdateCheckReport {
            current_version: canonical_cur,
            latest_version: manifest.version.clone(),
            update_available,
            published_at: manifest.published_at,
            notes: manifest.notes,
            platform: self.cfg.platform_key.clone(),
            artifact: platform_asset.as_ref().map(|a| a.artifact.clone()),
            download_size: platform_asset.as_ref().map(|a| a.size),
            sha256: platform_asset.as_ref().map(|a| a.sha256.clone()),
            source_url: winning_url,
            source_label,
            signature_algorithm: manifest.signature_algorithm,
            pubkey_fingerprint_short: pk_fp_short,
            message,
        };

        Ok((report, pending))
    }

    /// Stream-download the PQ-verified platform package into `staging_dir/<artifact>`, verifying
    /// exact byte count, SHA-256 digest, and NIST FIPS 204 ML-DSA-65 asset signature before
    /// returning the local archive path. Automatically fails over across mirror & GitHub URLs.
    pub async fn download_verified_asset<F>(
        &self,
        pending: &VerifiedPendingUpdate,
        staging_dir: &Path,
        mut on_progress: F,
    ) -> Result<(PathBuf, String)>
    where
        F: FnMut(UpdateProgressEvent),
    {
        // Re-verify manifest signature AND strict anti-downgrade before downloading a single byte.
        let remote_ver = pending.manifest.verify(
            &self.cfg.trusted_pubkey_b64,
            self.cfg.allow_loopback_http_for_test,
        )?;
        let persisted_state = load_update_state_in(&self.cfg.config_dir);
        ensure_strict_upgrade_allowed(
            &self.cfg.current_version,
            persisted_state.highest_seen_version.as_deref(),
            &remote_ver,
        )?;

        let expected_size = pending.asset.size;
        ensure!(
            expected_size > 0 && expected_size <= MAX_PACKAGE_BYTES,
            "更新包大小超出安全范围 ({expected_size} bytes)"
        );

        fs::create_dir_all(staging_dir)
            .with_context(|| format!("创建热更新暂存目录失败: {}", staging_dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(staging_dir, fs::Permissions::from_mode(0o700));
        }

        let urls = self.candidate_asset_urls(&pending.manifest, &pending.asset)?;
        let final_path = staging_dir.join(&pending.asset.artifact);
        let part_path = staging_dir.join(format!("{}.part", pending.asset.artifact));
        let mut attempt_errors = Vec::new();

        for url in &urls {
            let host = url_host_label(url);
            let _ = fs::remove_file(&part_path);

            on_progress(UpdateProgressEvent {
                phase: "downloading".into(),
                source_label: host.clone(),
                downloaded_bytes: 0,
                total_bytes: expected_size,
                percent: 0.0,
                message: format!("正在从 {host} 高速拉取更新包 v{}...", pending.manifest.version),
            });

            let attempt_res: Result<()> = async {
                let resp = tokio::time::timeout(
                    self.header_timeout(),
                    self.http
                        .get(url)
                        .header("Accept", "application/octet-stream")
                        .header("Accept-Encoding", "identity")
                        .send(),
                )
                .await
                .map_err(|_| anyhow!("建立 HTTPS 下载连接与 TLS 握手超时 ({host})"))?
                .context("建立 HTTPS 下载连接失败")?;

                let status = resp.status();
                ensure!(status.is_success(), "HTTP 状态码异常 {}", status.as_u16());

                if let Some(cl) = resp.content_length() {
                    ensure!(
                        cl == expected_size,
                        "服务器返回 Content-Length ({cl}) 与签名清单大小 ({expected_size}) 不一致"
                    );
                }

                let mut file = fs::File::create(&part_path)
                    .context("无法创建本地临时下载文件")?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
                }

                let mut hasher = Sha256::new();
                let mut downloaded: u64 = 0;
                let mut last_emit = Instant::now() - Duration::from_millis(200);
                let mut stream = resp.bytes_stream();

                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.context("网络下载数据流中断")?;
                    downloaded = downloaded.saturating_add(chunk.len() as u64);
                    ensure!(
                        downloaded <= expected_size,
                        "下载字节数超出签名清单上限 ({downloaded} > {expected_size})"
                    );
                    hasher.update(&chunk);
                    file.write_all(&chunk).context("写入本地更新缓存失败")?;

                    if last_emit.elapsed() >= Duration::from_millis(45) || downloaded == expected_size {
                        last_emit = Instant::now();
                        let pct = ((downloaded as f64 / expected_size as f64) * 100.0).clamp(0.0, 100.0);
                        on_progress(UpdateProgressEvent {
                            phase: "downloading".into(),
                            source_label: host.clone(),
                            downloaded_bytes: downloaded,
                            total_bytes: expected_size,
                            percent: pct,
                            message: format!(
                                "正在从 {host} 下载更新包 ({:.1} / {:.1} MB · {:.0}%)",
                                downloaded as f64 / 1_048_576.0,
                                expected_size as f64 / 1_048_576.0,
                                pct
                            ),
                        });
                    }
                }

                file.flush()?;
                file.sync_all()?;
                drop(file);

                on_progress(UpdateProgressEvent {
                    phase: "verifying".into(),
                    source_label: host.clone(),
                    downloaded_bytes: downloaded,
                    total_bytes: expected_size,
                    percent: 100.0,
                    message: "正在校验 SHA-256 摘要与 ML-DSA-65 后量子数字签名...".into(),
                });

                let digest_bytes: [u8; 32] = hasher.finalize().into();
                pending
                    .manifest
                    .verify_downloaded_asset_bytes(
                        &pending.platform_key,
                        downloaded,
                        &digest_bytes,
                        &self.cfg.trusted_pubkey_b64,
                    )
                    .with_context(|| {
                        format!(
                            "实际 SHA-256={} 与签名清单不一致",
                            hex_encode_lower(&digest_bytes)
                        )
                    })?;

                let _ = fs::remove_file(&final_path);
                fs::rename(&part_path, &final_path).context("重命名已验证更新包失败")?;
                Ok(())
            }
            .await;

            match attempt_res {
                Ok(()) => return Ok((final_path, host)),
                Err(e) => {
                    let _ = fs::remove_file(&part_path);
                    tracing::warn!("热更新源 {host} 下载失败，准备尝试备用源: {e:#}");
                    attempt_errors.push(format!("{host}: {e:#}"));
                }
            }
        }

        bail!(
            "所有更新下载源均拉取或签名校验失败：\n{}",
            attempt_errors.join("；")
        )
    }
}
