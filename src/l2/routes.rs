//! Which routes on the client's virtual adapter come from the remote network and must go
//! (used on Windows; platform independent so it can be tested anywhere).

use std::net::IpAddr;

/// Shortest on-link prefix left alone: no real network is larger.
const MIN_ONLINK_V4: u8 = 8;
const MIN_ONLINK_V6: u8 = 16;

/// Whether a route on the virtual adapter could pull this computer's own traffic into the
/// tunnel. A more specific route wins whatever the interface metric, so a DHCP server (options
/// 121/249, cf. CVE-2024-3661 "TunnelVision") or a router advertisement on the shared network
/// could take any destination over. Only on-link routes of a plausible size belong on the
/// adapter. `gateway`: the route has a next hop.
pub fn is_foreign(destination: IpAddr, prefix: u8, gateway: bool) -> bool {
    let min_onlink = match destination {
        IpAddr::V4(_) => MIN_ONLINK_V4,
        IpAddr::V6(_) => MIN_ONLINK_V6,
    };
    // 224.0.0.0/4 and ff00::/8 are on every adapter.
    gateway || (prefix < min_onlink && !destination.is_multicast())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn foreign(destination: &str, prefix: u8, gateway: bool) -> bool {
        is_foreign(destination.parse().unwrap(), prefix, gateway)
    }

    #[test]
    fn routes_through_a_gateway_go() {
        assert!(foreign("0.0.0.0", 0, true));
        assert!(foreign("0.0.0.0", 1, true));
        assert!(foreign("128.0.0.0", 1, true));
        assert!(foreign("8.8.8.8", 32, true));
        assert!(foreign("10.0.0.0", 8, true));
        assert!(foreign("::", 0, true));
        assert!(foreign("2000::", 3, true));
        assert!(foreign("2606:4700::", 32, true));
    }

    #[test]
    fn the_adapters_own_on_link_routes_stay() {
        for (destination, prefix) in [
            ("192.168.1.0", 24),
            ("192.168.1.20", 32),
            ("192.168.1.255", 32),
            ("169.254.0.0", 16),
            ("10.0.0.0", 8),
            ("224.0.0.0", 4),
            ("255.255.255.255", 32),
            ("fe80::", 64),
            ("fe80::1", 128),
            ("fd00:1234::", 64),
            ("ff00::", 8),
        ] {
            assert!(!foreign(destination, prefix, false), "{destination}/{prefix}");
        }
    }

    #[test]
    fn oversized_on_link_routes_go() {
        assert!(foreign("0.0.0.0", 0, false));
        assert!(foreign("0.0.0.0", 1, false));
        assert!(foreign("128.0.0.0", 1, false));
        assert!(foreign("8.0.0.0", 5, false));
        assert!(foreign("::", 0, false));
        assert!(foreign("2000::", 3, false));
    }
}
