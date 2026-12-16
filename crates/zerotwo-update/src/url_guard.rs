//! Strict HTTPS URL validation for Cloudflare Pages custom domains, CNAME mirrors, and asset links.
//!
//! Blocks plaintext `http://`, embedded userinfo credentials (`user:pass@`), query/fragment
//! smuggling on mirror origins, and SSRF against loopback, RFC1918 LAN, CGNAT, link-local,
//! or cloud metadata endpoints (`169.254.169.254`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail, ensure};

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        // Shared CGNAT 100.64.0.0/10 (Tailscale / Carrier NAT)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // Benchmark 198.18.0.0/15
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 0.0.0.0/8
        || o[0] == 0
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let seg0 = ip.segments()[0];
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        // Link-local fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
        // Unique local fc00::/7 (Tailscale fd7a:: / LAN ULA)
        || (seg0 & 0xfe00) == 0xfc00
}

fn validate_authority_host(authority: &str, allow_loopback_for_test: bool) -> Result<()> {
    ensure!(!authority.is_empty(), "URL 缺少域名");
    ensure!(
        !authority.contains('@'),
        "更新源 URL 禁止包含用户认证信息 (@)"
    );

    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let (v6_str, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("IPv6 地址缺少右括号 `]`"))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            Some(p)
        } else if after.is_empty() {
            None
        } else {
            bail!("IPv6 端口格式无效");
        };
        (v6_str, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        ensure!(!h.contains(':'), "未加方括号的 IPv6 地址格式无效");
        (h, Some(p))
    } else {
        (authority, None)
    };

    if let Some(port_str) = port_opt {
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("URL 端口号无效: {port_str}"))?;
        ensure!(port > 0, "URL 端口号不能为 0");
    }

    ensure!(!host.is_empty() && host.len() <= 253, "域名长度无效");
    let lower = host.to_ascii_lowercase();

    if let Ok(ip) = lower.parse::<IpAddr>() {
        if allow_loopback_for_test && ip.is_loopback() {
            return Ok(());
        }
        ensure!(
            !is_forbidden_ip(ip),
            "禁止使用内网、回环或元数据 IP 作为热更新源 ({ip})"
        );
        return Ok(());
    }

    if allow_loopback_for_test && lower == "localhost" {
        return Ok(());
    }

    ensure!(
        lower != "localhost"
            && !lower.ends_with(".localhost")
            && !lower.ends_with(".local")
            && !lower.ends_with(".internal"),
        "禁止使用本地或内网域名作为热更新源 ({lower})"
    );
    ensure!(lower.contains('.'), "请填写完整的公网域名（如 dl.alienware.eu.org）");
    for label in lower.split('.') {
        ensure!(
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "域名标签格式不合法: {label}"
        );
    }
    Ok(())
}

/// Validate and normalize a user-configured HTTPS mirror / CNAME base URL
/// (e.g., `https://dl.alienware.eu.org` or `https://cdn.example.com/apusdesk`),
/// returning the clean base URL without trailing `/`.
pub fn normalize_https_base_url(raw: &str) -> Result<String> {
    normalize_base_url_inner(raw, false)
}

pub fn normalize_base_url_with_test_flag(raw: &str, allow_loopback_http: bool) -> Result<String> {
    normalize_base_url_inner(raw, allow_loopback_http)
}

fn strip_scheme_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len() && input[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn normalize_base_url_inner(raw: &str, allow_loopback_http: bool) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "更新镜像地址不能为空");
    ensure!(
        !trimmed.bytes().any(|b| b.is_ascii_control() || b == b' '),
        "更新镜像地址包含非法空白或控制字符"
    );
    ensure!(
        !trimmed.contains('?') && !trimmed.contains('#'),
        "更新镜像基础地址请勿包含 ? 查询参数或 # 片段"
    );

    let (scheme, rest) = if let Some(r) = strip_scheme_ignore_ascii_case(trimmed, "https://") {
        ("https", r)
    } else if allow_loopback_http
        && let Some(r) = strip_scheme_ignore_ascii_case(trimmed, "http://")
    {
        ("http", r)
    } else {
        bail!("热更新镜像地址必须以 https:// 开头");
    };

    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    validate_authority_host(authority, allow_loopback_http && scheme == "http")?;

    let clean_path = path_part.trim_end_matches('/');
    ensure!(
        !clean_path.split('/').any(|seg| seg == ".."),
        "更新镜像路径不能包含 `..`"
    );

    Ok(format!(
        "{scheme}://{}{}",
        authority.to_ascii_lowercase(),
        clean_path
    ))
}

/// Validate an exact HTTPS download URL for `latest.json` or an update binary asset.
pub fn validate_download_url(raw: &str, allow_loopback_http: bool) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "下载 URL 不能为空");
    ensure!(
        !trimmed.bytes().any(|b| b.is_ascii_control() || b == b' '),
        "下载 URL 包含非法字符"
    );
    ensure!(!trimmed.contains('#'), "下载 URL 不能包含 # 片段");

    let (scheme, rest) = if let Some(r) = strip_scheme_ignore_ascii_case(trimmed, "https://") {
        ("https", r)
    } else if allow_loopback_http
        && let Some(r) = strip_scheme_ignore_ascii_case(trimmed, "http://")
    {
        ("http", r)
    } else {
        bail!("热更新下载链接必须使用 https:// ({trimmed})");
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => bail!("下载 URL 缺少文件路径 ({trimmed})"),
    };
    validate_authority_host(authority, allow_loopback_http && scheme == "http")?;
    ensure!(
        path_and_query.len() > 1,
        "下载 URL 缺少具体文件名 ({trimmed})"
    );
    Ok(format!(
        "{scheme}://{}{}",
        authority.to_ascii_lowercase(),
        path_and_query
    ))
}

/// Validate an HTTP redirect target URL during manifest or package retrieval.
///
/// Enforces all scheme (`https://`), credential (`@`), and SSRF / private-network host protections
/// of [`validate_download_url`], while permitting root-path (`https://host/`) redirects so a CDN
/// or domain redirecting a missing `/latest.json` to its homepage `/` is classified as an HTML
/// webpage response rather than a false-positive SSRF security alert.
pub fn validate_redirect_target_url(raw: &str, allow_loopback_http: bool) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "重定向目标 URL 不能为空");
    ensure!(
        !trimmed.bytes().any(|b| b.is_ascii_control() || b == b' '),
        "重定向目标 URL 包含非法字符"
    );
    ensure!(!trimmed.contains('#'), "重定向目标 URL 不能包含 # 片段");

    let (scheme, rest) = if let Some(r) = strip_scheme_ignore_ascii_case(trimmed, "https://") {
        ("https", r)
    } else if allow_loopback_http
        && let Some(r) = strip_scheme_ignore_ascii_case(trimmed, "http://")
    {
        ("http", r)
    } else {
        bail!("热更新重定向目标必须使用 https:// ({trimmed})");
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    };
    validate_authority_host(authority, allow_loopback_http && scheme == "http")?;
    Ok(format!(
        "{scheme}://{}{}",
        authority.to_ascii_lowercase(),
        path_and_query
    ))
}

/// Extract a concise display host label (e.g. `dl.alienware.eu.org` or `github.com`) for UI progress.
pub fn url_host_label(url: &str) -> String {
    let without_scheme = strip_scheme_ignore_ascii_case(url, "https://")
        .or_else(|| strip_scheme_ignore_ascii_case(url, "http://"))
        .unwrap_or(url);
    without_scheme
        .split('/')
        .next()
        .unwrap_or("远端镜像")
        .to_string()
}
