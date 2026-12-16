//! Virtual Overlay Network IP (Tailscale, ZeroTier, EasyTier, WireGuard) & LAN / IPv6 discovery.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use zerotwo_proto::{CandidateAddr, CandidateKind, OverlayProvider};

/// User-facing error returned when dialing a removed v0.6 built-in `100.126.x.y` relay address.
pub const LEGACY_BUILTIN_RELAY_REMOVED_MSG: &str = "v0.7.0 已移除内置 100.126.x.y 公共中转，请改用对方局域网 IP、Tailscale/EasyTier 虚拟网 IP、IPv6 或免输连接码 (ad1_...) 进行高速直连";

/// Returns `true` if `ip` belongs to the removed v0.6 built-in userspace Virtual IPv4 relay subnet (`100.126.0.0/16`).
pub fn is_legacy_builtin_relay_ipv4(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && v4.octets()[1] == 126)
}

/// Returns `true` if `ip` belongs to the RFC 6598 CGNAT range (`100.64.0.0/10`),
/// used by Tailscale and Headscale virtual overlay networks.
pub fn is_cgnat_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

/// Returns `true` if `ip` belongs to the RFC 2544 benchmark range (`198.18.0.0/15`),
/// used locally by split-tunnel Fake-IP proxy TUNs (Clash / Mihomo / Surge / Sing-Box)
/// rather than routable P2P virtual overlay networks.
pub fn is_fake_ip_proxy_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
}

/// Returns `true` if `ip` belongs to Clash / Sing-Box's local Fake-IPv6 TUN prefix (`fdfe:dcba:9876::/48`).
pub fn is_fake_ip_proxy_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0xfdfe && seg[1] == 0xdcba && seg[2] == 0x9876
}

/// Returns `true` if `ip` belongs to Tailscale's ULA IPv6 prefix (`fd7a:115c:a1e0::/48`).
pub fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
}

/// Returns `true` if `ip` is a globally routable public IPv6 unicast address (`2000::/3`),
/// excluding RFC 3849 documentation prefix (`2001:db8::/32`).
pub fn is_global_unicast_ipv6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    (seg[0] & 0xe000) == 0x2000
}

/// Returns `true` if `ip` is an IPv6 Unique Local Address (`fc00::/7`).
pub fn is_ula_ipv6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_local_virtual_hypervisor_iface(if_name: &str) -> bool {
    let lower = if_name.to_ascii_lowercase();
    lower.starts_with("vethernet (wsl")
        || lower.starts_with("vethernet (default switch")
        || lower.starts_with("vethernet (nat")
        || lower.contains("vmware network adapter vmnet")
        || lower.starts_with("vmnet")
        || lower.contains("virtualbox host-only")
        || lower.starts_with("vboxnet")
        || lower.contains("npcap loopback")
        || lower == "docker0"
        || lower.starts_with("br-")
        || lower.starts_with("veth")
        || lower.starts_with("virbr")
        || lower.starts_with("cni")
        || lower.starts_with("flannel")
        || lower.starts_with("podman")
        || lower.starts_with("awdl")
        || lower.starts_with("llw")
        || lower.starts_with("anpi")
        || lower.starts_with("bridge")
        || lower.starts_with("vmenet")
        || lower == "ap1"
}

fn detect_overlay_from_ifname(if_name: &str) -> Option<OverlayProvider> {
    let lower = if_name.to_ascii_lowercase();
    if lower.starts_with("tailscale") || lower.contains("tailscale") {
        Some(OverlayProvider::Tailscale)
    } else if lower.starts_with("zt") || lower.contains("zerotier") {
        Some(OverlayProvider::ZeroTier)
    } else if lower.starts_with("easytier")
        || lower.starts_with("et_")
        || lower.starts_with("et-")
        || (lower.starts_with("et")
            && lower[2..].chars().all(|c| c.is_ascii_digit())
            && lower.len() > 2)
    {
        Some(OverlayProvider::EasyTier)
    } else if lower.starts_with("wg") || lower.contains("wireguard") {
        Some(OverlayProvider::WireGuard)
    } else if lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.contains("wintun")
    {
        Some(OverlayProvider::GenericTun)
    } else {
        None
    }
}

/// Classify an `(interface_name, ip)` pair into a P2P candidate category, or `None` if unroutable
/// (loopback, link-local, multicast, unspecified).
pub fn classify_interface_ip(if_name: &str, ip: IpAddr) -> Option<CandidateKind> {
    classify_interface_ip_with_flags(if_name, ip, false)
}

/// Classify an `(interface_name, ip, is_p2p)` tuple into a P2P candidate category.
///
/// `is_p2p` comes from OS tunnel flags (`IFF_POINTOPOINT` on POSIX, `IF_TYPE_TUNNEL` / `IF_TYPE_PPP`
/// on Windows), enabling detection of custom-named Windows WireGuard/WinTun/EasyTier adapters.
pub fn classify_interface_ip_with_flags(
    if_name: &str,
    ip: IpAddr,
    is_p2p: bool,
) -> Option<CandidateKind> {
    // Normalize IPv4-mapped IPv6
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };

    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }

    match ip {
        IpAddr::V4(v4) => {
            if v4.is_link_local() || v4.is_broadcast() || is_fake_ip_proxy_ipv4(v4) {
                return None;
            }
            // 1. Tailscale / Headscale CGNAT subnet (`100.64.0.0/10`)
            if is_cgnat_ipv4(v4) {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::Tailscale,
                });
            }

            let oct = v4.octets();
            let is_easytier_default_subnet = oct[0] == 10 && oct[1] == 126 && oct[2] == 126;

            // 2. Named virtual network interfaces (ZeroTier, EasyTier, WireGuard, TUN/utun)
            if let Some(mut provider) = detect_overlay_from_ifname(if_name) {
                if provider == OverlayProvider::GenericTun {
                    if is_easytier_default_subnet || (oct[0] == 10 && oct[1] == 144) {
                        provider = OverlayProvider::EasyTier;
                    } else if oct[0] == 10 && oct[1] == 147 {
                        provider = OverlayProvider::ZeroTier;
                    }
                }
                return Some(CandidateKind::VirtualOverlay { provider });
            }

            // 3. EasyTier signature default subnet (`10.126.126.0/24`) even on localized Windows TAP names ("以太网 2")
            if is_easytier_default_subnet {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::EasyTier,
                });
            }

            // 4. OS point-to-point / tunnel interfaces (`IF_TYPE_TUNNEL` on Windows, `IFF_POINTOPOINT` on Unix)
            if is_p2p {
                let provider = if oct[0] == 10 && oct[1] == 144 {
                    OverlayProvider::EasyTier
                } else if oct[0] == 10 && oct[1] == 147 {
                    OverlayProvider::ZeroTier
                } else {
                    OverlayProvider::GenericTun
                };
                return Some(CandidateKind::VirtualOverlay { provider });
            }

            // 5. Filter out non-routable local VM/hypervisor/container/Apple-internal adapters
            //    (WSL vEthernet, VMnet, VirtualBox Host-Only, Docker/bridge, awdl0/llw0/anpi*)
            //    so tickets are not polluted with dead LAN candidates.
            if is_local_virtual_hypervisor_iface(if_name) {
                return None;
            }

            // 6. Physical LAN private IPv4 (`10/8`, `172.16/12`, `192.168/16`) or public IPv4 NIC
            Some(CandidateKind::Lan)
        }
        IpAddr::V6(v6) => {
            // Filter out fe80::/10 link-local (requires scope_id, cannot traverse across machines reliably via tickets)
            // and local Fake-IPv6 proxy TUN ranges (`fdfe:dcba:9876::/48`).
            if (v6.segments()[0] & 0xffc0) == 0xfe80 || is_fake_ip_proxy_ipv6(v6) {
                return None;
            }
            if is_tailscale_ipv6(v6) {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::Tailscale,
                });
            }
            if let Some(provider) = detect_overlay_from_ifname(if_name)
                && (is_ula_ipv6(v6) || is_global_unicast_ipv6(v6))
            {
                return Some(CandidateKind::VirtualOverlay { provider });
            }
            if is_p2p && is_ula_ipv6(v6) {
                return Some(CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::GenericTun,
                });
            }
            if is_local_virtual_hypervisor_iface(if_name) {
                return None;
            }
            if is_global_unicast_ipv6(v6) {
                return Some(CandidateKind::PublicIpv6);
            }
            None
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct LocalIfaceSubnet {
    pub ip: IpAddr,
    pub prefix_len: u8,
    pub kind: CandidateKind,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}

fn ipv4_in_subnet(target: Ipv4Addr, base: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len >= 32 {
        return target == base;
    }
    let mask = u32::MAX << (32 - prefix_len);
    (u32::from(target) & mask) == (u32::from(base) & mask)
}

fn ipv6_in_subnet(target: Ipv6Addr, base: Ipv6Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len >= 128 {
        return target == base;
    }
    let mask = u128::MAX << (128 - prefix_len);
    (u128::from(target) & mask) == (u128::from(base) & mask)
}

/// Longest-prefix match of `target_ip` against active local interfaces (`Lan` vs `VirtualOverlay`),
/// ignoring overly broad default-route VPN masks (`< /8` IPv4 or `< /32` IPv6) so full-tunnel VPNs
/// never misclassify public WAN STUN addresses and a `/24` LAN always beats a `/8` TUN.
pub(crate) fn match_ip_against_subnets(
    target_ip: IpAddr,
    subnets: &[LocalIfaceSubnet],
) -> Option<CandidateKind> {
    let target = normalize_ip(target_ip);
    let mut best: Option<(u8, CandidateKind)> = None;

    for sub in subnets {
        let matched = match (target, sub.ip) {
            (IpAddr::V4(t), IpAddr::V4(b)) => {
                (t == b) || (sub.prefix_len >= 8 && ipv4_in_subnet(t, b, sub.prefix_len))
            }
            (IpAddr::V6(t), IpAddr::V6(b)) => {
                (t == b) || (sub.prefix_len >= 32 && ipv6_in_subnet(t, b, sub.prefix_len))
            }
            _ => false,
        };
        if !matched {
            continue;
        }
        let eff_prefix = if target == sub.ip {
            match target {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            }
        } else {
            sub.prefix_len
        };
        let replace = match &best {
            None => true,
            Some((best_p, best_k)) => {
                eff_prefix > *best_p
                    || (eff_prefix == *best_p
                        && matches!(sub.kind, CandidateKind::Lan)
                        && !matches!(best_k, CandidateKind::Lan))
            }
        };
        if replace {
            best = Some((eff_prefix, sub.kind.clone()));
        }
    }

    best.map(|(_, kind)| kind)
}

fn snapshot_local_iface_subnets() -> Vec<LocalIfaceSubnet> {
    static CACHE: Mutex<Option<(Instant, Vec<LocalIfaceSubnet>)>> = Mutex::new(None);
    {
        let guard = CACHE.lock();
        if let Some((at, cached)) = guard.as_ref()
            && at.elapsed() < Duration::from_secs(3)
        {
            return cached.clone();
        }
    }

    let mut list = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if matches!(
                iface.oper_status,
                if_addrs::IfOperStatus::Down
                    | if_addrs::IfOperStatus::NotPresent
                    | if_addrs::IfOperStatus::LowerLayerDown
            ) {
                continue;
            }
            let ip = normalize_ip(iface.ip());
            let is_p2p = iface.is_p2p();
            let Some(kind) = classify_interface_ip_with_flags(&iface.name, ip, is_p2p) else {
                continue;
            };
            let prefix_len = match &iface.addr {
                if_addrs::IfAddr::V4(v4) => {
                    if v4.prefixlen > 0 {
                        v4.prefixlen.min(32)
                    } else {
                        u32::from(v4.netmask).leading_ones() as u8
                    }
                }
                if_addrs::IfAddr::V6(v6) => {
                    if v6.prefixlen > 0 {
                        v6.prefixlen.min(128)
                    } else {
                        u128::from(v6.netmask).leading_ones() as u8
                    }
                }
            };
            list.push(LocalIfaceSubnet {
                ip,
                prefix_len,
                kind,
            });
        }
    }
    *CACHE.lock() = Some((Instant::now(), list.clone()));
    list
}

/// Returns `true` if `ip` belongs to the same active physical LAN subnet as one of this
/// machine's local interfaces (or loopback).
pub(crate) fn is_same_local_lan_subnet(ip: IpAddr) -> bool {
    let norm = normalize_ip(ip);
    if norm.is_loopback() {
        return true;
    }
    matches!(
        match_ip_against_subnets(norm, &snapshot_local_iface_subnets()),
        Some(CandidateKind::Lan)
    )
}

/// Returns `true` if this machine currently has an active Virtual Overlay interface matching
/// `provider` or covering `ip`'s subnet (so dialing that overlay candidate is genuinely routable).
pub(crate) fn has_local_overlay_for(ip: IpAddr, provider: OverlayProvider) -> bool {
    let norm = normalize_ip(ip);
    let subnets = snapshot_local_iface_subnets();
    if matches!(
        match_ip_against_subnets(norm, &subnets),
        Some(CandidateKind::VirtualOverlay { .. })
    ) {
        return true;
    }
    subnets.iter().any(|s| {
        matches!(s.kind, CandidateKind::VirtualOverlay { provider: p } if p == provider)
            && (s.ip.is_ipv4() == norm.is_ipv4())
    })
}

/// Returns `true` if `ip` currently belongs to a local `VirtualOverlay` interface on this machine
/// (refreshed dynamically with a 3s TTL so VPNs started after daemon boot are recognized immediately).
pub fn is_local_virtual_overlay_ip(ip: IpAddr) -> bool {
    let norm = normalize_ip(ip);
    let subnets = snapshot_local_iface_subnets();
    subnets
        .iter()
        .any(|s| s.ip == norm && matches!(s.kind, CandidateKind::VirtualOverlay { .. }))
}

/// Classify a direct user-entered or incoming `IP:Port` address, consulting both well-known overlay
/// prefixes and active local TUN/overlay interface subnets (e.g. WireGuard `10.8.0.x/24`, ZeroTier
/// `192.168.192.x/24`, EasyTier custom subnets).
pub fn classify_direct_addr(addr: SocketAddr) -> CandidateKind {
    let ip = normalize_ip(addr.ip());
    match ip {
        IpAddr::V4(v4) if is_cgnat_ipv4(v4) => CandidateKind::VirtualOverlay {
            provider: OverlayProvider::Tailscale,
        },
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            if (oct[0] == 10 && oct[1] == 126 && oct[2] == 126) || (oct[0] == 10 && oct[1] == 144) {
                return CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::EasyTier,
                };
            } else if oct[0] == 10 && oct[1] == 147 {
                return CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::ZeroTier,
                };
            }
            if !v4.is_loopback()
                && let Some(matched @ CandidateKind::VirtualOverlay { .. }) =
                    match_ip_against_subnets(IpAddr::V4(v4), &snapshot_local_iface_subnets())
            {
                return matched;
            }
            if v4.is_private() || v4.is_loopback() {
                CandidateKind::Lan
            } else {
                CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                }
            }
        }
        IpAddr::V6(v6) if is_tailscale_ipv6(v6) => CandidateKind::VirtualOverlay {
            provider: OverlayProvider::Tailscale,
        },
        IpAddr::V6(v6) => {
            if let Some(matched @ CandidateKind::VirtualOverlay { .. }) =
                match_ip_against_subnets(IpAddr::V6(v6), &snapshot_local_iface_subnets())
            {
                return matched;
            }
            if is_ula_ipv6(v6) {
                CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::GenericTun,
                }
            } else {
                CandidateKind::PublicIpv6
            }
        }
    }
}

/// Enumerate all active local host network interfaces and return sorted P2P candidates for `bound_port`.
pub fn discover_local_candidates(bound_port: u16, allow_ipv6: bool) -> Vec<CandidateAddr> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };

    let mut raw = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if matches!(
            iface.oper_status,
            if_addrs::IfOperStatus::Down
                | if_addrs::IfOperStatus::NotPresent
                | if_addrs::IfOperStatus::LowerLayerDown
        ) {
            continue;
        }
        let ip = iface.ip();
        if ip.is_ipv6() && !allow_ipv6 {
            continue;
        }
        let is_p2p = iface.is_p2p();
        if let Some(kind) = classify_interface_ip_with_flags(&iface.name, ip, is_p2p) {
            raw.push(CandidateAddr {
                addr: SocketAddr::new(ip, bound_port),
                kind,
                interface_name: Some(iface.name),
            });
        }
    }

    raw.sort_by_key(|c| c.kind.priority_rank());
    let mut out = Vec::with_capacity(raw.len());
    for c in raw {
        if !out
            .iter()
            .any(|existing: &CandidateAddr| existing.addr == c.addr)
        {
            out.push(c);
        }
    }
    out
}

/// Returns `true` if this machine currently has at least one active non-link-local, non-Fake-IP
/// routable IPv6 interface (`PublicIpv6` `2000::/3` or IPv6 `VirtualOverlay` such as Tailscale ULA).
pub fn has_local_routable_ipv6() -> bool {
    discover_local_candidates(0, true)
        .iter()
        .any(|c| c.addr.is_ipv6())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_tailscale_zerotier_easytier_wireguard_ipv6_and_lan() {
        // Tailscale CGNAT IPv4 on macOS utun
        assert_eq!(
            classify_interface_ip("utun4", "100.101.55.9".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::Tailscale
            })
        );
        // Tailscale ULA IPv6
        assert_eq!(
            classify_interface_ip("utun4", "fd7a:115c:a1e0::1234".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::Tailscale
            })
        );
        // ZeroTier interface
        assert_eq!(
            classify_interface_ip("zt6abc123", "10.147.20.15".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::ZeroTier
            })
        );
        // EasyTier on utun via subnet heuristic & named interface
        assert_eq!(
            classify_interface_ip("utun7", "10.126.126.2".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::EasyTier
            })
        );
        assert_eq!(
            classify_interface_ip("easytier0", "192.168.99.2".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::EasyTier
            })
        );
        // WireGuard interface
        assert_eq!(
            classify_interface_ip("wg0", "10.8.0.2".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::WireGuard
            })
        );
        // Public IPv6
        assert_eq!(
            classify_interface_ip("en0", "240e:3a1:1234::99".parse().unwrap()),
            Some(CandidateKind::PublicIpv6)
        );
        // Physical LAN
        assert_eq!(
            classify_interface_ip("en0", "192.168.31.88".parse().unwrap()),
            Some(CandidateKind::Lan)
        );
        // Filtered unroutable addresses: link-local fe80::, loopback, 169.254.x.x, RFC3849 doc
        assert_eq!(
            classify_interface_ip("utun0", "fe80::1".parse().unwrap()),
            None
        );
        assert_eq!(
            classify_interface_ip("lo0", "127.0.0.1".parse().unwrap()),
            None
        );
        assert_eq!(
            classify_interface_ip("en0", "169.254.10.20".parse().unwrap()),
            None
        );
        assert_eq!(
            classify_interface_ip("en0", "2001:db8::1".parse().unwrap()),
            None
        );

        // Windows friendly interface names & point-to-point tunnel (`IF_TYPE_TUNNEL`) heuristics
        assert_eq!(
            classify_interface_ip(
                "ZeroTier One [8056c2e21c000001]",
                "10.147.17.5".parse().unwrap()
            ),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::ZeroTier
            })
        );
        assert_eq!(
            classify_interface_ip("以太网 2", "10.126.126.9".parse().unwrap()),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::EasyTier
            })
        );
        assert_eq!(
            classify_interface_ip_with_flags("office-cloud", "10.8.0.4".parse().unwrap(), true),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::GenericTun
            })
        );

        // Clash / Mihomo / Surge / Sing-Box local Fake-IP proxy TUN interfaces MUST NOT be
        // advertised as routable P2P VirtualOverlay candidates!
        assert_eq!(
            classify_interface_ip_with_flags("utun4", "198.18.0.1".parse().unwrap(), true),
            None
        );
        assert_eq!(
            classify_interface_ip_with_flags("Meta", "198.19.25.8".parse().unwrap(), true),
            None
        );
        assert_eq!(
            classify_interface_ip_with_flags("utun4", "fdfe:dcba:9876::1".parse().unwrap(), true),
            None
        );
    }

    #[test]
    fn longest_prefix_subnet_matching_detects_custom_wireguard_zerotier_and_protects_lan() {
        let subnets = vec![
            // Physical Wi-Fi LAN 10.0.0.128/24
            LocalIfaceSubnet {
                ip: "10.0.0.128".parse().unwrap(),
                prefix_len: 24,
                kind: CandidateKind::Lan,
            },
            // Broad /8 corporate TUN + /1 split-tunnel full VPN default route (must not hijack LAN or WAN!)
            LocalIfaceSubnet {
                ip: "10.0.0.2".parse().unwrap(),
                prefix_len: 8,
                kind: CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::GenericTun,
                },
            },
            LocalIfaceSubnet {
                ip: "0.0.0.0".parse().unwrap(),
                prefix_len: 1,
                kind: CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::WireGuard,
                },
            },
            // Custom WireGuard 10.8.0.1/24 & ZeroTier private managed subnet 192.168.192.5/24
            LocalIfaceSubnet {
                ip: "10.8.0.1".parse().unwrap(),
                prefix_len: 24,
                kind: CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::WireGuard,
                },
            },
            LocalIfaceSubnet {
                ip: "192.168.192.5".parse().unwrap(),
                prefix_len: 24,
                kind: CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::ZeroTier,
                },
            },
        ];

        assert_eq!(
            match_ip_against_subnets("10.8.0.42".parse().unwrap(), &subnets),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::WireGuard
            })
        );
        assert_eq!(
            match_ip_against_subnets("192.168.192.88".parse().unwrap(), &subnets),
            Some(CandidateKind::VirtualOverlay {
                provider: OverlayProvider::ZeroTier
            })
        );
        // Physical /24 LAN beats broad /8 TUN
        assert_eq!(
            match_ip_against_subnets("10.0.0.50".parse().unwrap(), &subnets),
            Some(CandidateKind::Lan)
        );
        // Public WAN STUN IP is NOT hijacked by /1 full-tunnel VPN mask
        assert_eq!(
            match_ip_against_subnets("111.206.174.2".parse().unwrap(), &subnets),
            None
        );

        // Local hypervisor / container / Apple P2P bridges must be filtered out from LAN
        for dead_nic in [
            "vEthernet (WSL (Hyper-V firewall))",
            "vEthernet (Default Switch)",
            "VMware Network Adapter VMnet8",
            "VirtualBox Host-Only Ethernet Adapter",
            "docker0",
            "br-abcdef123456",
            "awdl0",
            "llw0",
            "anpi0",
            "bridge100",
            "vmenet0",
        ] {
            assert_eq!(
                classify_interface_ip(dead_nic, "172.24.160.1".parse().unwrap()),
                None,
                "hypervisor/local bridge {dead_nic} must not pollute LAN candidates"
            );
        }
        // Legitimate physical NICs remain classified as Lan
        for phys_nic in ["en0", "eth0", "WLAN", "以太网"] {
            assert_eq!(
                classify_interface_ip(phys_nic, "192.168.1.50".parse().unwrap()),
                Some(CandidateKind::Lan),
                "physical NIC {phys_nic} must stay Lan"
            );
        }
    }
}
