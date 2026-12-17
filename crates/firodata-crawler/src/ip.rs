//! IP routability filtering and canonical node endpoint keys.

pub use firodata_db::is_routable_ip;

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
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
