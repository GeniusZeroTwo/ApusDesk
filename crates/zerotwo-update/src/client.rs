//! Multi-source HTTPS hot-update client (optional preferred mirror -> GitHub Releases ->
//! `dl.alienware.eu.org` gateway) with streaming SHA-256 + NIST FIPS 204
//! ML-DSA-65 verification and anti-rollback state persistence.

mod gateway;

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
    validate_download_url, validate_redirect_target_url,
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
    /// When empty, use GitHub Releases directly unless an environment override is set.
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

/// Structured classification of why `HotUpdateClient::check_for_updates` did not yield a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheckErrorKind {
    /// Official source(s) responded that no `latest.json` release manifest is published yet (e.g. HTTP 404),
    /// and no source triggered any cryptographic / security / integrity violation.
    NoPublishedManifest,
    /// Update servers responded with transient HTTP errors (e.g. 5xx / Cloudflare 522 / 429),
    /// or `highest_seen_version > current_version` while servers returned 404, with zero security violations.
    ServiceUnavailable,
    /// All update sources failed at network transport level (offline, DNS, TCP/TLS timeout),
    /// with zero security violations.
    NetworkUnreachable,
    /// An update source returned an unreadable/non-JSON manifest response without a valid fallback source.
    InvalidManifestResponse,
    /// Cryptographic signature failure, anti-rollback block, SSRF/unsafe redirect block,
    /// oversized/gzip-bomb payload rejection, or unsupported manifest schema.
    SecurityVerificationFailed,
    /// Local configuration error (e.g. missing trusted ML-DSA-65 public key or invalid mirror URL).
    ConfigurationError,
}

impl UpdateCheckErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoPublishedManifest => "no_published_manifest",
            Self::ServiceUnavailable => "service_unavailable",
            Self::NetworkUnreachable => "network_unreachable",
            Self::InvalidManifestResponse => "invalid_manifest_response",
            Self::SecurityVerificationFailed => "security_verification_failed",
            Self::ConfigurationError => "configuration_error",
        }
    }

    pub fn is_security_alert(self) -> bool {
        matches!(self, Self::SecurityVerificationFailed)
    }
}

/// Typed, user-friendly error returned (wrapped in `anyhow::Error`) by `HotUpdateClient::check_for_updates`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckError {
    pub kind: UpdateCheckErrorKind,
    pub current_version: Option<String>,
    pub user_message: String,
    pub technical_details: Vec<String>,
}

impl UpdateCheckError {
    pub fn configuration(
        current_version: Option<String>,
        user_message: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            kind: UpdateCheckErrorKind::ConfigurationError,
            current_version,
            user_message: user_message.into(),
            technical_details: vec![detail.into()],
        }
    }

    pub fn is_security_alert(&self) -> bool {
        self.kind.is_security_alert()
    }
}

impl std::fmt::Display for UpdateCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.user_message)
    }
}

impl std::error::Error for UpdateCheckError {}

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
    // Keep the winning TLS connection available to the separately created
    // installer client. Nothing from the WebView can supply this address.
    pub(crate) gateway: Option<gateway::Selection>,
}

/// Configuration for `HotUpdateClient`.
#[derive(Debug, Clone)]
pub struct UpdateClientConfig {
    pub current_version: String,
    pub platform_key: String,
    pub trusted_pubkey_b64: String,
    /// Official gateway for `/latest.json`, used if direct GitHub access fails.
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
    /// compiled-in ML-DSA-65 public key, GitHub Releases, and the official gateway.
    pub fn production(current_version: impl Into<String>, config_dir: PathBuf) -> Result<Self> {
        let settings = load_update_settings_in(&config_dir);
        let pubkey = embedded_pq_pubkey_b64()
            .unwrap_or("")
            .to_string();
        let platform_key = current_platform_key()
            .ok_or_else(|| anyhow!("当前操作系统/架构暂不支持内置二进制热更新"))?
            .to_string();
        let custom_mirror_base_url = if settings.custom_mirror_base_url.trim().is_empty() {
            Self::environment_mirror()?
        } else {
            Some(normalize_https_base_url(&settings.custom_mirror_base_url)?)
        };

        Ok(Self {
            current_version: current_version.into(),
            platform_key,
            trusted_pubkey_b64: pubkey,
            primary_base_url: DEFAULT_UPDATE_BASE_URL.to_string(),
            custom_mirror_base_url,
            github_repo: Some(DEFAULT_GITHUB_REPO.to_string()),
            config_dir,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(20),
            allow_loopback_http_for_test: false,
        })
    }

    pub fn environment_mirror() -> Result<Option<String>> {
        std::env::var("APUSDESK_UPDATE_BASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|raw| normalize_https_base_url(&raw))
            .transpose()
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

fn http_builder(cfg: &UpdateClientConfig) -> Result<reqwest::ClientBuilder> {
    let tls_cfg = cached_native_rustls_config()?;
    let allow_loopback = cfg.allow_loopback_http_for_test;
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if let Err(e) = validate_redirect_target_url(attempt.url().as_str(), allow_loopback) {
            return attempt.error(format!("拦截不安全的重定向目标: {e}"));
        }
        if attempt.previous().len() >= 6 {
            return attempt.error("HTTP 重定向次数过多 (>6)");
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

    Ok(builder)
}

fn push_unique_url(list: &mut Vec<String>, candidate: String) {
    if !list.iter().any(|existing| existing == &candidate) {
        list.push(candidate);
    }
}

fn extract_redirect_security_reason(err: &reqwest::Error) -> Option<String> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        let text = e.to_string();
        if text.contains("拦截不安全的重定向目标") {
            return Some(text);
        }
        cur = e.source();
    }
    None
}

fn is_redirect_loop_error(err: &reqwest::Error) -> bool {
    if err.is_redirect() {
        return true;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.to_string().contains("HTTP 重定向次数过多") {
            return true;
        }
        cur = e.source();
    }
    false
}

#[derive(Debug)]
enum SourceProbeFailure {
    NotPublished {
        host: String,
        detail: String,
        is_custom_only: bool,
    },
    ServiceUnavailable {
        host: String,
        detail: String,
    },
    NetworkUnreachable {
        host: String,
        detail: String,
    },
    InvalidResponse {
        host: String,
        reason: String,
        detail: String,
        is_custom_only: bool,
        is_html_or_empty: bool,
    },
    Security {
        host: String,
        reason: String,
        is_custom_only: bool,
    },
}

impl SourceProbeFailure {
    fn technical_entry(&self) -> String {
        match self {
            Self::NotPublished { host, detail, .. }
            | Self::ServiceUnavailable { host, detail }
            | Self::NetworkUnreachable { host, detail } => format!("{host}: {detail}"),
            Self::InvalidResponse { host, detail, .. } => format!("{host}: {detail}"),
            Self::Security { host, reason, .. } => format!("{host}: {reason}"),
        }
    }
}

fn format_invalid_manifest_error(
    canonical_cur: &str,
    host: &str,
    reason: &str,
    is_custom_only: bool,
    technical_details: Vec<String>,
) -> UpdateCheckError {
    let user_message = if is_custom_only {
        format!(
            "暂无法读取有效的更新版本清单（优选镜像源 {host}：{reason}），请检查镜像源配置或稍后再试"
        )
    } else {
        format!("暂无法读取有效的更新版本清单（{host}：{reason}），请稍后再试")
    };
    tracing::debug!(
        "检查更新收到无效清单响应: {}",
        technical_details.join("；")
    );
    UpdateCheckError {
        kind: UpdateCheckErrorKind::InvalidManifestResponse,
        current_version: Some(canonical_cur.to_string()),
        user_message,
        technical_details,
    }
}

fn summarize_probe_failures(
    canonical_cur: &str,
    cur_ver: &semver::Version,
    highest_seen_raw: Option<&str>,
    failures: Vec<SourceProbeFailure>,
) -> UpdateCheckError {
    let technical_details: Vec<String> = failures
        .iter()
        .map(SourceProbeFailure::technical_entry)
        .collect();

    // 1. Fail closed on any cryptographic signature, anti-rollback, SSRF redirect, or payload-limit alert.
    let security_reasons: Vec<String> = failures
        .iter()
        .filter_map(|f| match f {
            SourceProbeFailure::Security { host, reason, .. } => Some(format!("{host}：{reason}")),
            _ => None,
        })
        .collect();
    if !security_reasons.is_empty() {
        let user_message = if security_reasons.len() == 1 {
            format!("更新安全校验未通过（{}）", security_reasons[0])
        } else {
            format!("更新安全校验未通过：{}", security_reasons.join("；"))
        };
        tracing::warn!(
            "{user_message} | 诊断详情: {}",
            technical_details.join("；")
        );
        return UpdateCheckError {
            kind: UpdateCheckErrorKind::SecurityVerificationFailed,
            current_version: Some(canonical_cur.to_string()),
            user_message,
            technical_details,
        };
    }

    // 2. User-configured custom mirror returned an invalid/HTML body, OR an official source
    //    returned corrupted non-HTML JSON / bad compression. Surface immediately so broken
    //    custom mirrors or malformed manifest uploads are never silently hidden.
    if let Some((host, reason, is_custom_only)) = failures.iter().find_map(|f| match f {
        SourceProbeFailure::InvalidResponse {
            host,
            reason,
            is_custom_only,
            is_html_or_empty,
            ..
        } if *is_custom_only || !*is_html_or_empty => {
            Some((host.as_str(), reason.as_str(), *is_custom_only))
        }
        _ => None,
    }) {
        return format_invalid_manifest_error(
            canonical_cur,
            host,
            reason,
            is_custom_only,
            technical_details,
        );
    }

    // 3. Official source(s) responded HTTP 404 / 204 / 410 (no `latest.json` release manifest published yet),
    //    even if another official mirror returned 522/5xx, timed out, or served an SPA HTML fallback page,
    //    with zero security or integrity violations.
    let has_official_not_published = failures.iter().any(|f| {
        matches!(
            f,
            SourceProbeFailure::NotPublished {
                is_custom_only: false,
                ..
            }
        )
    });
    if has_official_not_published {
        let highest_opt = highest_seen_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| parse_normalized_semver(s).ok().map(|(_, v)| v));
        if let Some(highest) = highest_opt
            && &highest > cur_ver
        {
            let user_message = format!(
                "当前暂无可获取的更新清单（本机曾检测到新版 v{highest}，请稍后再试）"
            );
            tracing::debug!(
                "检查更新源返回 404 但本机 highest_seen=v{highest} > v{canonical_cur}: {}",
                technical_details.join("；")
            );
            return UpdateCheckError {
                kind: UpdateCheckErrorKind::ServiceUnavailable,
                current_version: Some(canonical_cur.to_string()),
                user_message,
                technical_details,
            };
        }

        let user_message = format!("暂无可用更新，当前已是最新版本 v{canonical_cur}");
        tracing::debug!(
            "检查更新完成（远端尚未发布更新版本清单）: {}",
            technical_details.join("；")
        );
        return UpdateCheckError {
            kind: UpdateCheckErrorKind::NoPublishedManifest,
            current_version: Some(canonical_cur.to_string()),
            user_message,
            technical_details,
        };
    }

    // 4. Official source returned an HTML webpage or empty 200 OK body while no other official source
    //    confirmed HTTP 404 (e.g. other sources were unreachable or 5xx).
    if let Some((host, reason, is_custom_only)) = failures.iter().find_map(|f| match f {
        SourceProbeFailure::InvalidResponse {
            host,
            reason,
            is_custom_only,
            ..
        } => Some((host.as_str(), reason.as_str(), *is_custom_only)),
        _ => None,
    }) {
        return format_invalid_manifest_error(
            canonical_cur,
            host,
            reason,
            is_custom_only,
            technical_details,
        );
    }

    // 4. Only a user-configured custom mirror returned 404 while official sources were unreachable.
    let has_custom_not_published = failures
        .iter()
        .any(|f| matches!(f, SourceProbeFailure::NotPublished { is_custom_only: true, .. }));
    if has_custom_not_published {
        let user_message =
            "暂无可用更新（优选镜像源未发布版本清单，官方更新源暂不可达，请稍后再试）".to_string();
        tracing::debug!(
            "优选镜像源 404 且官方源暂不可达: {}",
            technical_details.join("；")
        );
        return UpdateCheckError {
            kind: UpdateCheckErrorKind::ServiceUnavailable,
            current_version: Some(canonical_cur.to_string()),
            user_message,
            technical_details,
        };
    }

    // 5. Upstream HTTP 5xx / 522 / 429 / maintenance while no manifest could be retrieved.
    let has_service_unavailable = failures
        .iter()
        .any(|f| matches!(f, SourceProbeFailure::ServiceUnavailable { .. }));
    if has_service_unavailable {
        let user_message = "暂无可用更新（更新源正在同步或暂不可用，请稍后再试）".to_string();
        tracing::debug!(
            "更新源暂时不可用: {}",
            technical_details.join("；")
        );
        return UpdateCheckError {
            kind: UpdateCheckErrorKind::ServiceUnavailable,
            current_version: Some(canonical_cur.to_string()),
            user_message,
            technical_details,
        };
    }

    // 6. Pure transport / offline / DNS / timeout failure across all candidate sources.
    let user_message = "暂时无法连接更新服务器，请检查网络后重试".to_string();
    tracing::debug!(
        "所有更新源网络连接均不可达: {}",
        technical_details.join("；")
    );
    UpdateCheckError {
        kind: UpdateCheckErrorKind::NetworkUnreachable,
        current_version: Some(canonical_cur.to_string()),
        user_message,
        technical_details,
    }
}

pub struct HotUpdateClient {
    cfg: UpdateClientConfig,
    http: reqwest::Client,
}

impl HotUpdateClient {
    pub fn new(cfg: UpdateClientConfig) -> Result<Self> {
        let http = http_builder(&cfg)?
            .build()
            .context("构建热更新 HTTPS 客户端失败")?;
        Ok(Self { cfg, http })
    }

    pub fn config(&self) -> &UpdateClientConfig {
        &self.cfg
    }

    /// Ordered candidate URLs for `latest.json`:
    /// 1. User-configured preferred CNAME / mirror (`{custom}/latest.json`)
    /// 2. GitHub Releases latest signed manifest
    /// 3. Official gateway's last verified snapshot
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

        if let Some(ref repo) = self.cfg.github_repo
            && !repo.trim().is_empty()
        {
            let gh_url = format!(
                "https://github.com/{}/releases/latest/download/latest.json",
                repo.trim()
            );
            push_unique_url(&mut urls, validate_download_url(&gh_url, allow_test)?);
        }

        if !self.cfg.primary_base_url.trim().is_empty() {
            let base =
                normalize_base_url_with_test_flag(&self.cfg.primary_base_url, allow_test)?;
            push_unique_url(
                &mut urls,
                validate_download_url(&format!("{base}/latest.json"), allow_test)?,
            );
        }

        ensure!(!urls.is_empty(), "未配置任何可用的版本检查更新源");
        Ok(urls)
    }

    /// Ordered candidate download URLs for `asset`:
    /// 1. User-configured preferred CNAME / mirror (`{custom}/releases/v{version}/{artifact}`)
    /// 2. Direct GitHub release asset for the verified version
    /// 3. Remaining signed URLs, including the download gateway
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

        if let Some(ref repo) = self.cfg.github_repo
            && !repo.trim().is_empty()
        {
            let direct = format!(
                "https://github.com/{}/releases/download/v{}/{}",
                repo.trim(),
                manifest.version,
                asset.artifact
            );
            push_unique_url(&mut urls, validate_download_url(&direct, allow_test)?);
        }

        // Older manifests list the gateway first. Build a separate ordered
        // list so the signed transcript remains byte-for-byte unchanged.
        for u in &asset.urls {
            push_unique_url(&mut urls, validate_download_url(u, allow_test)?);
        }
        // Before the gateway, releases larger than the Pages static limit
        // could contain only a GitHub URL. They are now streamable too.
        if self.cfg.github_repo.as_deref() == Some(DEFAULT_GITHUB_REPO)
            && self.cfg.primary_base_url == DEFAULT_UPDATE_BASE_URL
        {
            let gateway = format!(
                "{DEFAULT_UPDATE_BASE_URL}/releases/v{}/{}",
                manifest.version, asset.artifact
            );
            push_unique_url(&mut urls, validate_download_url(&gateway, allow_test)?);
        }

        ensure!(!urls.is_empty(), "没有可用的更新包下载链接");
        Ok(urls)
    }

    fn header_timeout(&self, url: &str) -> Duration {
        let timeout = self
            .cfg
            .connect_timeout
            .saturating_add(self.cfg.read_timeout)
            .max(Duration::from_secs(1));
        if self.cfg.primary_base_url == DEFAULT_UPDATE_BASE_URL
            && url.starts_with("https://github.com/")
        {
            // A stalled GitHub redirect must not hold up the ready gateway.
            timeout.min(Duration::from_secs(6))
        } else {
            timeout
        }
    }

    async fn probe_manifest_bytes(
        &self,
        http: &reqwest::Client,
        url: &str,
        is_custom_only: bool,
    ) -> std::result::Result<Vec<u8>, SourceProbeFailure> {
        let host = url_host_label(url);
        let send_res = tokio::time::timeout(
            self.header_timeout(url),
            http.get(url)
                .header("Cache-Control", "no-cache, no-store, max-age=0")
                .header("Pragma", "no-cache")
                .header("Accept", "application/json")
                .header("Accept-Encoding", "identity")
                .send(),
        )
        .await;

        let resp = match send_res {
            Err(_) => {
                return Err(SourceProbeFailure::NetworkUnreachable {
                    host,
                    detail: "HTTPS 握手与响应头超时".into(),
                });
            }
            Ok(Err(req_err)) => {
                if let Some(sec_reason) = extract_redirect_security_reason(&req_err) {
                    return Err(SourceProbeFailure::Security {
                        host,
                        reason: sec_reason,
                        is_custom_only,
                    });
                }
                if is_redirect_loop_error(&req_err) {
                    return Err(SourceProbeFailure::ServiceUnavailable {
                        host,
                        detail: "HTTP 重定向次数过多 (>6)".into(),
                    });
                }
                let detail = if req_err.is_timeout() {
                    "网络连接超时".to_string()
                } else {
                    format!("网络连接失败 ({req_err})")
                };
                return Err(SourceProbeFailure::NetworkUnreachable { host, detail });
            }
            Ok(Ok(resp)) => resp,
        };

        let status = resp.status();
        if matches!(
            status,
            reqwest::StatusCode::NO_CONTENT
                | reqwest::StatusCode::NOT_FOUND
                | reqwest::StatusCode::GONE
        ) {
            return Err(SourceProbeFailure::NotPublished {
                host,
                detail: format!("HTTP {}", status.as_u16()),
                is_custom_only,
            });
        }
        if !status.is_success() {
            return Err(SourceProbeFailure::ServiceUnavailable {
                host,
                detail: format!("HTTP {}", status.as_u16()),
            });
        }

        if let Some(cl) = resp.content_length()
            && cl > MAX_MANIFEST_BYTES as u64
        {
            return Err(SourceProbeFailure::Security {
                host,
                reason: format!("latest.json 响应体积过大 ({cl} bytes > {MAX_MANIFEST_BYTES})"),
                is_custom_only,
            });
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
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => {
                    return Err(SourceProbeFailure::NetworkUnreachable {
                        host,
                        detail: format!("读取版本清单数据流中断 ({e})"),
                    });
                }
            };
            if buf.len().saturating_add(chunk.len()) > MAX_MANIFEST_BYTES {
                return Err(SourceProbeFailure::Security {
                    host,
                    reason: format!("latest.json 数据流超出最大体积限制 ({MAX_MANIFEST_BYTES} bytes)"),
                    is_custom_only,
                });
            }
            buf.extend_from_slice(&chunk);
        }
        if buf.is_empty() {
            return Err(SourceProbeFailure::InvalidResponse {
                host,
                reason: "版本清单响应内容为空".into(),
                detail: "latest.json 响应内容为空".into(),
                is_custom_only,
                is_html_or_empty: true,
            });
        }

        let is_gzip_encoding = content_encoding
            .split(',')
            .any(|tok| matches!(tok.trim(), "gzip" | "x-gzip"));
        if is_gzip_encoding && buf.starts_with(&[0x1f, 0x8b]) {
            let mut decoder = flate2::read::GzDecoder::new(&buf[..])
                .take((MAX_MANIFEST_BYTES as u64).saturating_add(1));
            let mut decompressed = Vec::with_capacity(4096);
            if let Err(e) = decoder.read_to_end(&mut decompressed) {
                return Err(SourceProbeFailure::InvalidResponse {
                    host,
                    reason: "解压版本清单失败".into(),
                    detail: format!("解压 gzip 编码的 latest.json 失败 ({e})"),
                    is_custom_only,
                    is_html_or_empty: false,
                });
            }
            if decompressed.len() > MAX_MANIFEST_BYTES {
                return Err(SourceProbeFailure::Security {
                    host,
                    reason: format!(
                        "latest.json gzip 解压后超出最大体积限制 ({MAX_MANIFEST_BYTES} bytes)"
                    ),
                    is_custom_only,
                });
            }
            if decompressed.is_empty() {
                return Err(SourceProbeFailure::InvalidResponse {
                    host,
                    reason: "版本清单解压后内容为空".into(),
                    detail: "latest.json gzip 解压后内容为空".into(),
                    is_custom_only,
                    is_html_or_empty: true,
                });
            }
            return Ok(decompressed);
        }

        if !content_encoding.is_empty()
            && content_encoding != "identity"
            && !buf.trim_ascii_start().starts_with(b"{")
        {
            return Err(SourceProbeFailure::InvalidResponse {
                host,
                reason: format!("更新源返回了不支持的压缩编码 ({content_encoding})"),
                detail: format!(
                    "更新源忽略 Accept-Encoding: identity 返回了不支持的压缩编码 ({content_encoding})"
                ),
                is_custom_only,
                is_html_or_empty: false,
            });
        }

        Ok(buf)
    }

    /// Check for updates across configured sources, verify NIST FIPS 204 ML-DSA-65 signatures,
    /// enforce anti-downgrade & anti-rollback policies, and return `(UpdateCheckReport, Option<VerifiedPendingUpdate>)`.
    pub async fn check_for_updates(
        &self,
    ) -> Result<(UpdateCheckReport, Option<VerifiedPendingUpdate>)> {
        let (canonical_cur, cur_ver) =
            parse_normalized_semver(&self.cfg.current_version).map_err(|e| {
                anyhow::Error::new(UpdateCheckError::configuration(
                    None,
                    format!("当前客户端版本号格式无效：{e:#}"),
                    format!("{e:#}"),
                ))
            })?;

        let (_, pk_bytes) = parse_pq_public_key(&self.cfg.trusted_pubkey_b64).map_err(|e| {
            let msg = if self.cfg.trusted_pubkey_b64.trim().is_empty() {
                "当前构建未配置热更新后量子签名公钥，暂无法在线检查更新".to_string()
            } else {
                format!("热更新后量子签名公钥配置无效：{e:#}")
            };
            anyhow::Error::new(UpdateCheckError::configuration(
                Some(canonical_cur.clone()),
                msg,
                format!("{e:#}"),
            ))
        })?;
        let pk_fp = pq_pubkey_fingerprint_hex(&pk_bytes);
        let pk_fp_short = pk_fp[..12].to_string();

        let mut persisted_state = load_update_state_in(&self.cfg.config_dir);

        let allow_test = self.cfg.allow_loopback_http_for_test;
        let primary_manifest_url = (!self.cfg.primary_base_url.trim().is_empty())
            .then(|| {
                normalize_base_url_with_test_flag(&self.cfg.primary_base_url, allow_test)
                    .and_then(|b| validate_download_url(&format!("{b}/latest.json"), allow_test))
            })
            .transpose()
            .map_err(|e| {
                anyhow::Error::new(UpdateCheckError::configuration(
                    Some(canonical_cur.clone()),
                    format!("默认更新源地址配置无效：{e:#}"),
                    format!("{e:#}"),
                ))
            })?;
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
            .transpose()
            .map_err(|e| {
                anyhow::Error::new(UpdateCheckError::configuration(
                    Some(canonical_cur.clone()),
                    format!("优选镜像源地址配置无效：{e:#}"),
                    format!("{e:#}"),
                ))
            })?;
        let has_distinct_custom_and_primary = match (&custom_manifest_url, &primary_manifest_url) {
            (Some(c), Some(p)) => c != p,
            _ => false,
        };
        let has_official_candidates = primary_manifest_url.is_some()
            || self
                .cfg
                .github_repo
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());

        let manifest_urls = self.candidate_manifest_urls().map_err(|e| {
            anyhow::Error::new(UpdateCheckError::configuration(
                Some(canonical_cur.clone()),
                format!("{e:#}"),
                format!("{e:#}"),
            ))
        })?;
        let mut failures = Vec::new();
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

        // Overlap gateway DNS/TLS with the normal manifest request. If no
        // update is available, an unfinished discovery is simply dropped.
        let mut discovery = std::pin::pin!(gateway::discover(&self.cfg, &self.http));
        let mut edges = None;
        let gateway_manifest = format!("{DEFAULT_UPDATE_BASE_URL}/latest.json");
        for url in &manifest_urls {
            let host = url_host_label(url);
            let is_custom_only = has_official_candidates
                && custom_manifest_url.as_deref() == Some(url.as_str())
                && primary_manifest_url.as_deref() != Some(url.as_str());
            let result = if url == &gateway_manifest {
                if edges.is_none() {
                    edges = Some(discovery.as_mut().await);
                }
                if let Some(edge) = edges.as_ref().and_then(|list| list.first()) {
                    let pinned = self.probe_manifest_bytes(&edge.http, url, is_custom_only);
                    match tokio::time::timeout(Duration::from_secs(4), pinned).await {
                        Err(_)
                        | Ok(Err(
                            SourceProbeFailure::NetworkUnreachable { .. }
                            | SourceProbeFailure::ServiceUnavailable { .. },
                        )) => {
                            self.probe_manifest_bytes(&self.http, url, is_custom_only)
                                .await
                        }
                        Ok(result) => result,
                    }
                } else {
                    self.probe_manifest_bytes(&self.http, url, is_custom_only)
                        .await
                }
            } else {
                let mut request =
                    std::pin::pin!(self.probe_manifest_bytes(&self.http, url, is_custom_only));
                tokio::select! {
                    response = &mut request => response,
                    ready = &mut discovery, if edges.is_none() => {
                        edges = Some(ready);
                        request.await
                    }
                }
            };
            match result {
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
                                    // A stale third-party mirror must not hide a new official release.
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
                                    failures.push(SourceProbeFailure::Security {
                                        host,
                                        reason: format!("{e:#}"),
                                        is_custom_only,
                                    });
                                }
                            }
                        }
                        Err(e) => {
                            failures.push(SourceProbeFailure::Security {
                                host,
                                reason: format!("签名校验未通过 ({e:#})"),
                                is_custom_only,
                            });
                        }
                    },
                    Err(e) => {
                        let is_html = raw_bytes.trim_ascii_start().starts_with(b"<");
                        let reason = if is_html {
                            "更新源返回了网页内容而非版本清单".to_string()
                        } else {
                            "远端版本清单格式异常".to_string()
                        };
                        failures.push(SourceProbeFailure::InvalidResponse {
                            host,
                            reason,
                            detail: format!("清单 JSON 解析失败 ({e})"),
                            is_custom_only,
                            is_html_or_empty: is_html,
                        });
                    }
                },
                Err(probe_err) => {
                    failures.push(probe_err);
                }
            }
        }

        // Never allow a lagging custom mirror (`custom_up_to_date_fallback`) or an older lagging
        // release (`stale_newer_fallback`) to mask a cryptographic/rollback/SSRF security failure
        // observed on an official release channel when no official source verified cleanly.
        let has_official_security_failure = failures.iter().any(|f| {
            matches!(
                f,
                SourceProbeFailure::Security {
                    is_custom_only: false,
                    ..
                }
            )
        });
        let resolved_quad = if verified_quad.is_some() {
            verified_quad
        } else if has_official_security_failure {
            None
        } else {
            custom_up_to_date_fallback.or(stale_newer_fallback)
        };

        let Some((manifest, remote_ver, disposition, winning_url)) = resolved_quad else {
            return Err(anyhow::Error::new(summarize_probe_failures(
                &canonical_cur,
                &cur_ver,
                persisted_state.highest_seen_version.as_deref(),
                failures,
            )));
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
                    let mut message = format!(
                        "发现新版本 v{next_ver}（ML-DSA-65 后量子签名已校验 · 数据源 {source_label}）"
                    );
                    let mut gateway = None;
                    if let Some(url) = self
                        .candidate_asset_urls(&manifest, &asset)?
                        .into_iter()
                        .find(|url| gateway::is_package(url))
                    {
                        let ready = match edges {
                            Some(ready) => ready,
                            None => discovery.await,
                        };
                        gateway = gateway::fastest(ready, &url, asset.size).await;
                        if let Some(route) = &gateway {
                            message.push_str(&format!(" · 网关优选 {}", route.label()));
                        }
                    }
                    let pending = VerifiedPendingUpdate {
                        manifest: manifest.clone(),
                        platform_key: self.cfg.platform_key.clone(),
                        asset,
                        manifest_source_url: winning_url.clone(),
                        gateway,
                    };
                    (true, Some(pending), message)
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

        ensure!(
            pending.manifest.platforms.get(&pending.platform_key) == Some(&pending.asset),
            "待下载更新包与已验签平台信息不一致"
        );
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

        let mut urls = std::collections::VecDeque::from(
            self.candidate_asset_urls(&pending.manifest, &pending.asset)?,
        );
        let final_path = staging_dir.join(&pending.asset.artifact);
        let part_path = staging_dir.join(format!("{}.part", pending.asset.artifact));
        let mut attempt_errors = Vec::new();
        let mut saw_security_failure = false;
        let mut saw_http_status_failure = false;
        let mut last_local_io_failure: Option<String> = None;

        let mut gateway = pending.gateway.clone();
        while let Some(url) = urls.pop_front() {
            let host = url_host_label(&url);
            let mut selected = gateway.take_if(|_| gateway::is_package(&url));
            if selected.as_ref().is_some_and(|route| !route.fresh()) {
                on_progress(UpdateProgressEvent {
                    phase: "checking".into(),
                    source_label: host.clone(),
                    downloaded_bytes: 0,
                    total_bytes: expected_size,
                    percent: 0.0,
                    message: "正在重新测试下载网关线路…".into(),
                });
                let edges = gateway::discover(&self.cfg, &self.http).await;
                selected = gateway::fastest(edges, &url, expected_size).await;
            }
            // A measured IP is a preference, never the only route. Retry
            // through the normal resolver if that connection goes away.
            let (http, label, timeout) = match &selected {
                Some(route) => {
                    urls.push_front(url.clone());
                    (
                        &route.edge.http,
                        format!("{host} · 优选 {}", route.edge.ip),
                        Duration::from_secs(6),
                    )
                }
                None => (&self.http, host.clone(), self.header_timeout(&url)),
            };
            let _ = fs::remove_file(&part_path);

            on_progress(UpdateProgressEvent {
                phase: "downloading".into(),
                source_label: host.clone(),
                downloaded_bytes: 0,
                total_bytes: expected_size,
                percent: 0.0,
                message: format!("正在从 {label} 拉取更新包 v{}...", pending.manifest.version),
            });

            let attempt_res: Result<()> = async {
                let resp = tokio::time::timeout(
                    timeout,
                    http.get(&url)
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
                                "正在从 {label} 下载更新包 ({:.1} / {:.1} MB · {:.0}%)",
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
                    let err_text = format!("{e:#}");
                    if err_text.contains("拦截不安全的重定向目标")
                        || err_text.contains("与签名清单大小")
                        || err_text.contains("超出签名清单上限")
                        || err_text.contains("字节大小不匹配")
                        || err_text.contains("SHA-256")
                        || err_text.contains("后量子签名复核失败")
                    {
                        saw_security_failure = true;
                    } else if err_text.contains("无法创建本地临时下载文件")
                        || err_text.contains("写入本地更新缓存失败")
                        || err_text.contains("重命名已验证更新包失败")
                    {
                        last_local_io_failure = Some(err_text.clone());
                    } else if err_text.contains("HTTP 状态码异常")
                        || err_text.contains("HTTP 重定向次数过多")
                    {
                        saw_http_status_failure = true;
                    }
                    tracing::warn!("热更新源 {label} 下载失败，准备尝试备用源: {err_text}");
                    attempt_errors.push(format!("{label}: {err_text}"));
                }
            }
        }

        if saw_security_failure {
            bail!(
                "更新包安全或完整性校验未通过（已拒绝安装）：{}",
                attempt_errors.join("；")
            );
        }
        if let Some(io_reason) = last_local_io_failure {
            bail!("写入本地热更新缓存失败，请检查磁盘空间或目录权限（{io_reason}）");
        }
        tracing::warn!(
            "所有更新包下载源暂不可用: {}",
            attempt_errors.join("；")
        );
        if saw_http_status_failure {
            bail!("更新包文件正在同步或下载源暂不可用，请稍后再试");
        }
        bail!("下载更新包时网络连接中断或超时，请检查网络后重试")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_first_respects_preferred_mirrors_and_legacy_signed_urls() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = UpdateClientConfig::production("0.8.2", dir.path().into()).unwrap();
        cfg.custom_mirror_base_url = None;
        let mut client = HotUpdateClient::new(cfg).unwrap();
        let github = "https://github.com/GeniusZeroTwo/ApusDesk/releases";
        let direct_manifest = format!("{github}/latest/download/latest.json");
        let gateway_manifest = format!("{DEFAULT_UPDATE_BASE_URL}/latest.json");
        let name = "ApusDesk-0.8.3-windows-x64.zip";
        let direct = format!("{github}/download/v0.8.3/{name}");
        let gateway = format!("{DEFAULT_UPDATE_BASE_URL}/releases/v0.8.3/{name}");
        let keys = crate::generate_pq_keypair().unwrap();
        let (pk, sk) = crate::parse_pq_signing_key(&keys.seed_hex).unwrap();
        let manifest = UpdateManifest::sign_new(
            "0.8.3",
            "2026-12-16T18:42:54Z".into(),
            String::new(),
            vec![crate::UnsignedAssetInput {
                platform: "windows-x64".into(),
                artifact: name.into(),
                urls: vec![gateway.clone(), direct.clone()],
                sha256: crate::sha256_hex(b"zip"),
                size: 3,
            }],
            pk,
            &sk,
            false,
        )
        .unwrap();
        let asset = &manifest.platforms["windows-x64"];
        for (preferred, manifests, assets) in [
            (
                None,
                vec![direct_manifest.clone(), gateway_manifest.clone()],
                vec![direct.clone(), gateway.clone()],
            ),
            (
                Some("https://mirror.example.org/app/"),
                vec![
                    "https://mirror.example.org/app/latest.json".into(),
                    direct_manifest.clone(),
                    gateway_manifest.clone(),
                ],
                vec![
                    format!("https://mirror.example.org/app/releases/v0.8.3/{name}"),
                    direct.clone(),
                    gateway.clone(),
                ],
            ),
            (
                Some(DEFAULT_UPDATE_BASE_URL),
                vec![gateway_manifest, direct_manifest],
                vec![gateway.clone(), direct.clone()],
            ),
        ] {
            client.cfg.custom_mirror_base_url = preferred.map(str::to_owned);
            assert_eq!(client.candidate_manifest_urls().unwrap(), manifests);
            assert_eq!(client.candidate_asset_urls(&manifest, asset).unwrap(), assets);
        }
        manifest.verify(&keys.public_key_b64, false).unwrap();
        client.cfg.custom_mirror_base_url = None;
        let mut github_only = asset.clone();
        github_only.urls.remove(0);
        assert_eq!(
            client.candidate_asset_urls(&manifest, &github_only).unwrap(),
            [direct, gateway]
        );
    }

    #[test]
    fn summarize_probe_failures_handles_spa_html_plus_official_404_vs_corrupt_json() {
        let cur_ver = semver::Version::parse("0.8.1").unwrap();

        // 1. Official Cloudflare Pages serving SPA fallback HTML (before `404.html` + `latest.json`
        //    are deployed) + official GitHub Releases returning HTTP 404 -> `NoPublishedManifest`.
        let spa_plus_404 = summarize_probe_failures(
            "0.8.1",
            &cur_ver,
            None,
            vec![
                SourceProbeFailure::InvalidResponse {
                    host: "dl.alienware.eu.org".into(),
                    reason: "更新源返回了网页内容而非版本清单".into(),
                    detail: "清单 JSON 解析失败 (expected value at line 1 column 1)".into(),
                    is_custom_only: false,
                    is_html_or_empty: true,
                },
                SourceProbeFailure::NotPublished {
                    host: "github.com".into(),
                    detail: "HTTP 404".into(),
                    is_custom_only: false,
                },
            ],
        );
        assert_eq!(spa_plus_404.kind, UpdateCheckErrorKind::NoPublishedManifest);
        assert_eq!(
            spa_plus_404.user_message,
            "暂无可用更新，当前已是最新版本 v0.8.1"
        );

        // 2. Same SPA HTML + official 404 when `highest_seen > current` -> `ServiceUnavailable`
        //    (never falsely claims v0.8.1 is latest when v0.8.3 was previously PQ-verified).
        let spa_plus_404_rollback_guard = summarize_probe_failures(
            "0.8.1",
            &cur_ver,
            Some("0.8.3"),
            vec![
                SourceProbeFailure::InvalidResponse {
                    host: "dl.alienware.eu.org".into(),
                    reason: "更新源返回了网页内容而非版本清单".into(),
                    detail: "清单 JSON 解析失败".into(),
                    is_custom_only: false,
                    is_html_or_empty: true,
                },
                SourceProbeFailure::NotPublished {
                    host: "github.com".into(),
                    detail: "HTTP 404".into(),
                    is_custom_only: false,
                },
            ],
        );
        assert_eq!(
            spa_plus_404_rollback_guard.kind,
            UpdateCheckErrorKind::ServiceUnavailable
        );
        assert!(spa_plus_404_rollback_guard.user_message.contains("v0.8.3"));

        // 3. Official Pages serving truncated/corrupted non-HTML JSON + official GitHub 404
        //    -> `InvalidManifestResponse` so broken `latest.json` uploads are still surfaced!
        let corrupt_json_plus_404 = summarize_probe_failures(
            "0.8.1",
            &cur_ver,
            None,
            vec![
                SourceProbeFailure::InvalidResponse {
                    host: "dl.alienware.eu.org".into(),
                    reason: "远端版本清单格式异常".into(),
                    detail: "清单 JSON 解析失败 (EOF while parsing an object)".into(),
                    is_custom_only: false,
                    is_html_or_empty: false,
                },
                SourceProbeFailure::NotPublished {
                    host: "github.com".into(),
                    detail: "HTTP 404".into(),
                    is_custom_only: false,
                },
            ],
        );
        assert_eq!(
            corrupt_json_plus_404.kind,
            UpdateCheckErrorKind::InvalidManifestResponse
        );
        assert!(corrupt_json_plus_404.user_message.contains("格式异常"));
    }
}
