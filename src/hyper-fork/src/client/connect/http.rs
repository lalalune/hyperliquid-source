//! Binary-verified reconstruction of `z_forks/hyper-fork/src/client/connect/http.rs`
//! (node #115 `0x2e7c100..0x2e7d609` and `0x15aeae0..0x15af9cc`).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

/// Error returned by the non-panicking override resolver when two patterns match
/// the same destination URL. The text has the arguments of `0x2e7d3e7`: the first
/// pattern as an `Option`, the second one, and the whole map
/// (RE-012-i11360-https-client).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AmbiguousUrlOverride {
    pub first_pattern: String,
    pub second_pattern: String,
    pub url_to_socket_addr: BTreeMap<String, SocketAddr>,
}

impl fmt::Display for AmbiguousUrlOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "two matching urls {:?} {} {:?}",
            Some(&self.first_pattern),
            self.second_pattern,
            Some(&self.url_to_socket_addr)
        )
    }
}

impl std::error::Error for AmbiguousUrlOverride {}

/// Connector configuration matching `#115` `HttpConfig` with `url_to_socket_addr`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpConfig {
    pub enforce_http: bool,
    pub connect_timeout: Option<Duration>,
    pub nodelay: bool,
    pub keep_alive: Option<Duration>,
    pub reuse_address: bool,
    /// Custom `hyper-fork` override map (`HttpConfig + 0x20` in `#115`).
    pub url_to_socket_addr: Option<BTreeMap<String, SocketAddr>>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enforce_http: true,
            connect_timeout: None,
            nodelay: false,
            keep_alive: None,
            reuse_address: false,
            url_to_socket_addr: None,
        }
    }
}

/// Output of `ConnectingTcpRemote::connect` state 0 (`#115` `0x15aeae0`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectPlan {
    pub addrs: Vec<SocketAddr>,
    /// Budget for each attempt, computed before applying an override.
    pub attempt_timeout: Option<Duration>,
    pub override_notice: Option<String>,
}

/// `ConnectingTcpRemote` carrying an optional per-URL `SocketAddr` override.
#[derive(Clone, Debug)]
pub struct ConnectingTcpRemote {
    dst_url: String,
    dns_addrs: std::vec::IntoIter<SocketAddr>,
    attempt_timeout: Option<Duration>,
    override_addr: Option<SocketAddr>,
}

impl PartialEq for ConnectingTcpRemote {
    fn eq(&self, other: &Self) -> bool {
        self.dst_url == other.dst_url
            && self.dns_addrs.as_slice() == other.dns_addrs.as_slice()
            && self.attempt_timeout == other.attempt_timeout
            && self.override_addr == other.override_addr
    }
}

impl Eq for ConnectingTcpRemote {}

impl ConnectingTcpRemote {
    pub fn new(dst_url: impl Into<String>, dns_addrs: Vec<SocketAddr>, override_addr: Option<SocketAddr>) -> Self {
        Self::with_timeout(dst_url.into(), dns_addrs.into_iter(), None, override_addr)
    }

    // #115 0x2e7d9e0 divides by the remaining count in this remote,
    // even when the poll will substitute a single address.
    #[inline(never)]
    fn with_timeout(
        dst_url: String,
        dns_addrs: std::vec::IntoIter<SocketAddr>,
        timeout: Option<Duration>,
        override_addr: Option<SocketAddr>,
    ) -> Self {
        let attempt_timeout = timeout.map(|budget| budget / dns_addrs.len() as u32);
        Self {
            dst_url,
            dns_addrs,
            attempt_timeout,
            override_addr,
        }
    }

    pub fn override_addr(&self) -> Option<SocketAddr> {
        self.override_addr
    }

    /// Execute `#115` `ConnectingTcpRemote::connect` state 0 (`0x15aeae0`, `http.rs:558:85`):
    /// when `override_addr` is `Some(addr)`, format `"hyper-fork only trying {} on {}\n"`
    /// with the address first (`0x15aec3e`) and replace the DNS list with the 1-element vector `[addr]`.
    pub fn plan_connect(&self) -> ConnectPlan {
        if let Some(addr) = self.override_addr {
            let notice = format!("hyper-fork only trying {} on {}\n", addr, self.dst_url);
            ConnectPlan {
                addrs: vec![addr],
                attempt_timeout: self.attempt_timeout,
                override_notice: Some(notice),
            }
        } else {
            ConnectPlan {
                addrs: self.dns_addrs.as_slice().to_vec(),
                attempt_timeout: self.attempt_timeout,
                override_notice: None,
            }
        }
    }
}

/// `ConnectingTcp` constructor implementing `#115` `0x2e7c100` (`http.rs:494:21`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectingTcp {
    remote: ConnectingTcpRemote,
}

impl ConnectingTcp {
    /// Non-panicking version of `#115` `ConnectingTcp::new` override matching.
    pub fn try_resolve_override(
        dst_url: &str,
        url_to_socket_addr: Option<&BTreeMap<String, SocketAddr>>,
    ) -> Result<Option<SocketAddr>, AmbiguousUrlOverride> {
        let Some(map) = url_to_socket_addr else {
            return Ok(None);
        };
        let mut matching_url: Option<&str> = None;
        let mut override_addr: Option<SocketAddr> = None;
        for (pattern, &addr) in map {
            if dst_url.contains(pattern.as_str()) {
                if let Some(first) = matching_url {
                    return Err(AmbiguousUrlOverride {
                        first_pattern: first.to_string(),
                        second_pattern: pattern.clone(),
                        url_to_socket_addr: map.clone(),
                    });
                }
                matching_url = Some(pattern.as_str());
                override_addr = Some(addr);
            }
        }
        Ok(override_addr)
    }

    /// Exact `#115` `ConnectingTcp::new` (`0x2e7c100`, `http.rs:494:21`):
    /// panics with `"two matching urls {:?} {} {:?}"` when >= 2 map keys match `dst_url`.
    pub fn new(dst_url: &str, dns_addrs: Vec<SocketAddr>, config: &HttpConfig) -> Self {
        let override_addr = match Self::try_resolve_override(
            dst_url,
            config.url_to_socket_addr.as_ref(),
        ) {
            Ok(addr) => addr,
            Err(err) => panic!("{err}"),
        };
        Self {
            remote: ConnectingTcpRemote::with_timeout(
                dst_url.to_owned(),
                dns_addrs.into_iter(),
                config.connect_timeout,
                override_addr,
            ),
        }
    }

    pub fn remote(&self) -> &ConnectingTcpRemote {
        &self.remote
    }

    pub fn plan_connect(&self) -> ConnectPlan {
        self.remote.plan_connect()
    }
}

/// Reconstructed `hyper_fork::client::HttpConnector` carrying `HttpConfig`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HttpConnector {
    config: HttpConfig,
}

impl HttpConnector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enforce_http(&mut self, is_enforced: bool) {
        self.config.enforce_http = is_enforced;
    }

    pub fn is_enforcing_http(&self) -> bool {
        self.config.enforce_http
    }

    pub fn set_connect_timeout(&mut self, dur: Option<Duration>) {
        self.config.connect_timeout = dur;
    }

    pub fn set_nodelay(&mut self, nodelay: bool) {
        self.config.nodelay = nodelay;
    }

    pub fn set_keepalive(&mut self, dur: Option<Duration>) {
        self.config.keep_alive = dur;
    }

    pub fn set_reuse_address(&mut self, reuse_address: bool) {
        self.config.reuse_address = reuse_address;
    }

    pub fn set_url_to_socket_addr(&mut self, map: Option<BTreeMap<String, SocketAddr>>) {
        self.config.url_to_socket_addr = map;
    }

    pub fn url_to_socket_addr(&self) -> Option<&BTreeMap<String, SocketAddr>> {
        self.config.url_to_socket_addr.as_ref()
    }

    pub fn config(&self) -> &HttpConfig {
        &self.config
    }

    /// Resolve a `ConnectPlan` for `dst_url` against `dns_addrs` using the
    /// `#115` `url_to_socket_addr` override rules.
    pub fn connect_plan(&self, dst_url: &str, dns_addrs: Vec<SocketAddr>) -> ConnectPlan {
        ConnectingTcp::new(dst_url, dns_addrs, &self.config).plan_connect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port)
    }

    fn v6(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)
    }

    #[test]
    fn none_override_passes_through_dns_addrs() {
        let conn = HttpConnector::new();
        let dns = vec![v4(8080), v6(8080)];
        let plan = conn.connect_plan("https://api.hyperliquid.xyz/info", dns.clone());
        assert_eq!(plan.addrs, dns);
        assert_eq!(plan.override_notice, None);
    }

    #[test]
    fn single_override_replaces_dns_and_formats_notice() {
        let mut conn = HttpConnector::new();
        let mut map = BTreeMap::new();
        map.insert("api.hyperliquid.xyz".to_string(), v4(3001));
        map.insert("other.example".to_string(), v6(4001));
        conn.set_url_to_socket_addr(Some(map));

        let plan = conn.connect_plan(
            "https://api.hyperliquid.xyz/info",
            vec![v4(443), v6(443)],
        );
        assert_eq!(plan.addrs, vec![v4(3001)]);
        assert_eq!(
            plan.override_notice.as_deref(),
            Some("hyper-fork only trying 127.0.0.1:3001 on https://api.hyperliquid.xyz/info\n")
        );
    }

    #[test]
    fn timeout_precedes_single_address_override() {
        let mut conn = HttpConnector::new();
        conn.set_connect_timeout(Some(Duration::new(7, 1)));
        let dns = vec![v4(1), v4(2), v4(3)];
        let expected = Some(Duration::new(2, 333_333_333));
        assert_eq!(conn.connect_plan("api", dns.clone()).attempt_timeout, expected);
        conn.set_url_to_socket_addr(Some(BTreeMap::from([("api".into(), v6(4))])));
        let plan = conn.connect_plan("api", dns);
        assert_eq!(plan.addrs, [v6(4)]);
        assert_eq!(plan.attempt_timeout, expected);
        conn.set_connect_timeout(None);
        assert_eq!(conn.connect_plan("api", vec![]).attempt_timeout, None);
    }

    #[test]
    fn timeout_uses_remaining_entries_and_wide_seconds() {
        let mut addresses = vec![v4(1); 7].into_iter();
        addresses.next();
        let remote = ConnectingTcpRemote::with_timeout(
            String::new(),
            addresses,
            Some(Duration::new(4_294_967_297, 9)),
            None,
        );
        let plan = remote.plan_connect();
        assert_eq!(plan.addrs.len(), 6);
        assert_eq!(plan.attempt_timeout, Some(Duration::new(715_827_882, 833_333_334)));
    }

    #[test]
    #[should_panic(expected = "divide by zero error when dividing duration by scalar")]
    fn configured_zero_timeout_on_empty_remote_panics_even_with_override() {
        let mut conn = HttpConnector::new();
        conn.set_url_to_socket_addr(Some(BTreeMap::from([("api".into(), v4(1))])));
        conn.set_connect_timeout(Some(Duration::ZERO));
        conn.connect_plan("api", vec![]);
    }

    #[test]
    fn two_matching_urls_panics_with_node115_message() {
        let mut conn = HttpConnector::new();
        let mut map = BTreeMap::new();
        map.insert("api.".to_string(), v4(3001));
        map.insert("hyperliquid".to_string(), v4(3002));
        conn.set_url_to_socket_addr(Some(map));

        let err = ConnectingTcp::try_resolve_override(
            "https://api.hyperliquid.xyz/info",
            conn.url_to_socket_addr(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "two matching urls Some(\"api.\") hyperliquid Some({\"api.\": 127.0.0.1:3001, \"hyperliquid\": 127.0.0.1:3002})"
        );

        let panic_res = std::panic::catch_unwind(|| {
            conn.connect_plan("https://api.hyperliquid.xyz/info", vec![]);
        });
        assert!(panic_res.is_err());
    }

    #[test]
    fn utf8_and_empty_pattern_matching() {
        let mut map = BTreeMap::new();
        map.insert("".to_string(), v6(9000));
        let got = ConnectingTcp::try_resolve_override("https://π.example/path", Some(&map)).unwrap();
        assert_eq!(got, Some(v6(9000)));
    }
}
