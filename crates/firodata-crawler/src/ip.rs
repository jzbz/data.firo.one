//! IP routability filtering and canonical node endpoint keys.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` if `ip` is globally routable on the public Internet (rejecting loopback,
/// RFC1918 private ranges, link-local, CGNAT, documentation, ULA, and multicast addresses).
pub fn is_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_routable_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_routable_v4(mapped);
            }
            is_routable_v6(v6)
        }
    }
}

fn is_routable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 198.18.0.0/15 (benchmarking)
    if (o[0] == 192 && o[1] == 0 && o[2] == 0) || (o[0] == 198 && (o[1] & 0xfe) == 18) {
        return false;
    }
    // 240.0.0.0/4 (reserved)
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_routable_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg = ip.segments();
    // Unique local (fc00::/7)
    if (seg[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local (fe80::/10)
    if (seg[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Documentation (2001:db8::/32)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    true
}

/// Formats a canonical endpoint key (`1.2.3.4:8168`, `[2001:db8::1]:8168`, or `host.onion:8168`).
pub fn canonical_key(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routability_filters_private_and_allows_public() {
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_routable_ip(IpAddr::V4(Ipv4Addr::new(95, 179, 153, 189))));

        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
        ))));
        assert!(is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0, 0, 0, 0, 0, 1
        ))));
    }
}
