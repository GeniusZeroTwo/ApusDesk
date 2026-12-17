//! Route selection for an explicitly configured HTTPS mirror. TLS, SNI and
//! HTTP routing always use the hostname entered by the user.
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use futures::{StreamExt, stream::FuturesUnordered};
use reqwest::{Client, StatusCode, header};
use tokio::time::timeout;

use super::{UpdateClientConfig, http_builder};
use crate::{is_forbidden_ip, normalize_https_base_url};

const MAX_EDGES: usize = 4;
const SAMPLE_BYTES: u64 = 64 * 1024;
const PROBE_LIMIT: Duration = Duration::from_secs(4);

#[derive(Clone, Debug)]
pub(super) struct Edge {
    pub ip: IpAddr,
    pub http: Client,
}

#[derive(Clone, Debug)]
pub(crate) struct Selection {
    pub(super) edge: Edge,
    pub(super) url: String,
    measured: Instant,
    elapsed: Duration,
}

impl Selection {
    pub(super) fn fresh(&self) -> bool {
        self.measured.elapsed() < Duration::from_secs(300)
    }

    pub(super) fn label(&self) -> String {
        format!(
            "{}（64 KiB 用时 {} ms）",
            self.edge.ip,
            self.elapsed.as_millis()
        )
    }
}

pub(super) struct Mirror {
    base: String,
    host: String,
    port: u16,
}

impl Mirror {
    pub(super) fn configured(cfg: &UpdateClientConfig) -> Option<Self> {
        if cfg.allow_loopback_http_for_test {
            return None;
        }
        let base = normalize_https_base_url(cfg.custom_mirror_base_url.as_deref()?).ok()?;
        let url = reqwest::Url::parse(&base).ok()?;
        Some(Self {
            host: url.domain()?.to_owned(),
            port: url.port_or_known_default()?,
            base,
        })
    }

    pub(super) fn manifest_url(&self) -> String {
        format!("{}/latest.json", self.base)
    }

    pub(super) fn package_url(&self, version: &str, artifact: &str) -> String {
        format!("{}/releases/v{version}/{artifact}", self.base)
    }
}

// A system resolver may provide just one address or a local proxy placeholder.
// Send only the configured hostname, never the mirror path, to the DNS resolver.
async fn dns_answers(http: &Client, host: &str, kind: &str) -> Option<Vec<IpAddr>> {
    let mut response = http
        .get(format!(
            "https://cloudflare-dns.com/dns-query?name={host}&type={kind}"
        ))
        .header(header::ACCEPT, "application/dns-json")
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > 8192 {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let dns: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    Some(
        dns["Answer"]
            .as_array()?
            .iter()
            .filter_map(|record| {
                if record["name"].as_str()?.trim_end_matches('.') != host
                    || !matches!(record["type"].as_u64(), Some(1 | 28))
                {
                    return None;
                }
                record["data"].as_str()?.parse().ok()
            })
            .collect(),
    )
}

fn add_ips(ips: &mut Vec<IpAddr>, answers: impl IntoIterator<Item = IpAddr>) {
    for ip in answers {
        if ips.len() >= MAX_EDGES {
            break;
        }
        if !is_forbidden_ip(ip) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
}

async fn candidates(http: &Client, mirror: &Mirror) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if let Ok(Ok(addrs)) = timeout(
        Duration::from_millis(800),
        tokio::net::lookup_host((mirror.host.as_str(), mirror.port)),
    )
    .await
    {
        add_ips(&mut ips, addrs.map(|addr| addr.ip()));
    }
    if ips.len() < 2 {
        let lookup = |kind| {
            timeout(
                Duration::from_millis(1200),
                dns_answers(http, &mirror.host, kind),
            )
        };
        let (v4, v6) = tokio::join!(lookup("A"), lookup("AAAA"));
        for answers in [v4, v6].into_iter().flatten().flatten() {
            add_ips(&mut ips, answers);
        }
    }
    ips
}

async fn connect(cfg: &UpdateClientConfig, mirror: &Mirror, ip: IpAddr) -> Option<Edge> {
    let http = http_builder(cfg)
        .ok()?
        .resolve(&mirror.host, SocketAddr::new(ip, mirror.port))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;
    let response = http
        .head(mirror.manifest_url())
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .ok()?;
    // Keep system proxies in effect. If the socket goes to a proxy, do not
    // attribute its performance to a DNS answer it might not have used.
    (response.status() == StatusCode::OK && response.remote_addr()?.ip() == ip)
        .then_some(Edge { ip, http })
}

pub(super) async fn discover(
    cfg: &UpdateClientConfig,
    http: &Client,
    mirror: &Mirror,
) -> Vec<Edge> {
    let mut probes: FuturesUnordered<_> = candidates(http, mirror)
        .await
        .into_iter()
        .map(|ip| connect(cfg, mirror, ip))
        .collect();
    let mut edges = Vec::new();
    while let Some(edge) = probes.next().await {
        if let Some(edge) = edge {
            edges.push(edge);
            // Do not let an unreachable address family delay a usable route.
            let _ = timeout(Duration::from_millis(400), async {
                while let Some(result) = probes.next().await {
                    edges.extend(result);
                }
            })
            .await;
            break;
        }
    }
    edges
}

async fn sample(edge: Edge, url: &str, size: u64) -> Option<Selection> {
    let start = Instant::now();
    let mut response = edge
        .http
        .get(url)
        .header(header::RANGE, format!("bytes=0-{}", SAMPLE_BYTES - 1))
        .header(header::ACCEPT_ENCODING, "identity")
        .timeout(PROBE_LIMIT)
        .send()
        .await
        .ok()?;
    if response.status() != StatusCode::PARTIAL_CONTENT
        || response.remote_addr()?.ip() != edge.ip
        || response
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        || response
            .headers()
            .get(header::CONTENT_RANGE)?
            .to_str()
            .ok()?
            != format!("bytes 0-{}/{size}", SAMPLE_BYTES - 1)
        || response
            .content_length()
            .is_some_and(|len| len != SAMPLE_BYTES)
    {
        return None;
    }
    let mut read = 0;
    while let Some(chunk) = response.chunk().await.ok()? {
        read += chunk.len() as u64;
        if read > SAMPLE_BYTES {
            return None;
        }
    }
    (read == SAMPLE_BYTES).then(|| Selection {
        edge,
        url: url.to_owned(),
        elapsed: start.elapsed(),
        measured: Instant::now(),
    })
}

pub(super) async fn fastest(edges: Vec<Edge>, url: &str, size: u64) -> Option<Selection> {
    if size <= SAMPLE_BYTES {
        return None;
    }
    // Equal-sized GETs on warmed connections: first complete, valid 206 wins.
    // Dropping the other futures cancels the remaining transfers.
    let mut probes: FuturesUnordered<_> = edges
        .into_iter()
        .map(|edge| sample(edge, url, size))
        .collect();
    while let Some(result) = probes.next().await {
        if result.is_some() {
            return result;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn candidates_exclude_private_and_duplicate_addresses() {
        let mut ips = vec![];
        add_ips(
            &mut ips,
            [
                "127.0.0.1",
                "::1",
                "::ffff:10.0.0.1",
                "198.18.11.154",
                "169.254.169.254",
                "104.21.16.1",
                "104.21.16.1",
                "2606:4700:3030::6815:2001",
            ]
            .map(|ip| ip.parse().unwrap()),
        );
        assert_eq!(ips.len(), 2);
    }

    #[test]
    fn route_selection_requires_an_explicit_domain_and_preserves_port_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = UpdateClientConfig::production("0.8.2", dir.path().into()).unwrap();
        for value in [
            None,
            Some(""),
            Some("https://1.1.1.1"),
            Some("http://mirror.example.org"),
        ] {
            cfg.custom_mirror_base_url = value.map(str::to_owned);
            assert!(Mirror::configured(&cfg).is_none());
        }
        cfg.custom_mirror_base_url = Some("https://Mirror.Example.org:8443/app/".into());
        let mirror = Mirror::configured(&cfg).unwrap();
        assert_eq!(mirror.host, "mirror.example.org");
        assert_eq!(mirror.port, 8443);
        assert_eq!(
            mirror.manifest_url(),
            "https://mirror.example.org:8443/app/latest.json"
        );
        assert_eq!(
            mirror.package_url("0.8.5", "pkg.zip"),
            "https://mirror.example.org:8443/app/releases/v0.8.5/pkg.zip"
        );
    }

    #[tokio::test]
    async fn sample_requires_a_complete_range_and_skips_stalled_connections() {
        let tls = super::super::cached_native_rustls_config().unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let url = format!("http://{addr}/package");
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let mut n = 0;
                    while !buf[..n].ends_with(b"\r\n\r\n") {
                        let Ok(read) = socket.read(&mut buf[n..]).await else {
                            return;
                        };
                        if read == 0 {
                            return;
                        }
                        n += read;
                    }
                    let request = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    if !request.contains("range: bytes=0-65535") {
                        return;
                    }
                    let (status, range, len) = if request.contains("test-case: stall") {
                        let _ = socket.read(&mut buf).await;
                        return;
                    } else if request.contains("test-case: full") {
                        ("200 OK", "0-65535/100000", 65536)
                    } else if request.contains("test-case: short") {
                        ("206 Partial Content", "0-65535/100000", 1)
                    } else if request.contains("test-case: wrong") {
                        ("206 Partial Content", "0-65535/100001", 65536)
                    } else {
                        ("206 Partial Content", "0-65535/100000", 65536)
                    };
                    let encoding = if request.contains("test-case: encoded") {
                        "Content-Encoding: gzip\r\n"
                    } else {
                        ""
                    };
                    let headers = format!(
                        "HTTP/1.1 {status}\r\nContent-Range: bytes {range}\r\n{encoding}Connection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(headers.as_bytes()).await;
                    let _ = socket.write_all(&vec![0; len]).await;
                });
            }
        });
        let edge = |case: &'static str| {
            let mut headers = header::HeaderMap::new();
            headers.insert("test-case", header::HeaderValue::from_static(case));
            Edge {
                ip: addr.ip(),
                http: Client::builder()
                    .tls_backend_preconfigured(tls.clone())
                    .no_proxy()
                    .default_headers(headers)
                    .build()
                    .unwrap(),
            }
        };
        assert!(
            fastest(
                vec![edge("full"), edge("short"), edge("wrong"), edge("encoded")],
                &url,
                100000
            )
            .await
            .is_none()
        );
        let winner = timeout(
            Duration::from_secs(2),
            fastest(vec![edge("stall"), edge("valid")], &url, 100000),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(winner.fresh());
        task.abort();
    }

    #[tokio::test]
    #[ignore = "requires the live download gateway and a direct HTTPS connection"]
    async fn live_gateway_selects_and_verifies_a_signed_download() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = UpdateClientConfig::production("0.8.2", dir.path().into()).unwrap();
        cfg.custom_mirror_base_url = Some(crate::DEFAULT_UPDATE_BASE_URL.into());
        cfg.platform_key = "windows-x64".into();
        let checker = super::super::HotUpdateClient::new(cfg.clone()).unwrap();
        let (report, pending) = checker.check_for_updates().await.unwrap();
        eprintln!("{}", report.message);
        let pending = pending.unwrap();
        let selected = pending.gateway.as_ref().expect("no valid 64 KiB sample");
        let installer = super::super::HotUpdateClient::new(cfg).unwrap();
        let mut used = false;
        let (file, host) = installer
            .download_verified_asset(&pending, &dir.path().join("stage"), |ev| {
                if ev.downloaded_bytes == ev.total_bytes && ev.phase == "downloading" {
                    used = ev.message.contains(&selected.edge.ip.to_string());
                }
            })
            .await
            .unwrap();
        assert!(used);
        assert_eq!(host, crate::url_host_label(crate::DEFAULT_UPDATE_BASE_URL));
        assert_eq!(file.metadata().unwrap().len(), pending.asset.size);
        eprintln!("verified {} bytes via {}", pending.asset.size, host);
    }
}
