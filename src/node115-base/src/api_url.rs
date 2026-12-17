//! API route names and HTTP URL construction on Linux x86-64 node #115.
use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ApiUrl {
    Xyz,
    XyzTestnet,
    XyzSandbox,
    XyzSandboxPublic,
    Local,
    Custom(SocketAddr),
}

impl ApiUrl {
    /// The callers at 0x2ae8030 and 0x2cb3830 shift the packed selector
    /// by 16 times the tag. Only the low two bits affect the x86-64 shift.
    pub const fn from_chain_tag(mode: u8) -> Self {
        match mode & 3 {
            0 => Self::Local,
            1 => Self::XyzSandbox,
            2 => Self::XyzTestnet,
            _ => Self::Xyz,
        }
    }

    /// The two HTTP clients prepend the same four bytes to every suffix.
    ///
    /// # Panics
    /// A selected sandbox must have its exact key in the supplied map.
    #[must_use]
    pub fn base_url<'a>(&self, hosts: impl FnOnce() -> &'a BTreeMap<String, Ipv4Addr>) -> String {
        let suffix = self.suffix(hosts);
        format!("http{suffix}")
    }

    // 0x154afa0. Only the sandbox arms force the configuration.
    #[inline(never)]
    fn suffix<'a>(&self, hosts: impl FnOnce() -> &'a BTreeMap<String, Ipv4Addr>) -> String {
        #[inline(always)]
        fn sandbox(hosts: &BTreeMap<String, Ipv4Addr>, key: &str) -> String {
            let ip = hosts[key];
            format!("://{ip}:3001/")
        }
        match self {
            Self::Xyz => "s://api.hyperliquid.xyz/".to_owned(),
            Self::XyzTestnet => "s://api.hyperliquid-testnet.xyz/".to_owned(),
            Self::XyzSandbox => sandbox(hosts(), "WebSandbox"),
            Self::XyzSandboxPublic => sandbox(hosts(), "WebSandboxPublic"),
            Self::Local => format!("://localhost:{}/", 3001),
            Self::Custom(addr) => format!("://{addr}/"),
        }
    }
}

impl fmt::Display for ApiUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xyz => write!(f, "Xyz"),
            Self::XyzTestnet => write!(f, "XyzTestnet"),
            Self::XyzSandbox => write!(f, "XyzSandbox"),
            Self::XyzSandboxPublic => write!(f, "XyzSandboxPublic"),
            Self::Local => write!(f, "Local"),
            Self::Custom(_) => write!(f, "Custom"),
        }
    }
}

/// Fixed-address convenience API. Its historical WebSandbox variant is
/// localhost. Use [`ApiUrl`] for configuration-backed sandbox addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApiUrlKind {
    Mainnet,
    Testnet,
    WebSandbox,
}

impl ApiUrlKind {
    /// Fixed endpoints used by the offline workspace checks.
    pub const fn base_url(self) -> &'static str {
        match self {
            ApiUrlKind::Mainnet => "https://api.hyperliquid.xyz/",
            ApiUrlKind::Testnet => "https://api.hyperliquid-testnet.xyz/",
            ApiUrlKind::WebSandbox => "http://localhost:3001/",
        }
    }

    pub fn endpoint(self, path: &str) -> String {
        let trimmed = path.strip_prefix('/').unwrap_or(path);
        format!("{}{trimmed}", self.base_url())
    }
}

/// Socket branch of the #115 API URL builder (tags 0 and 1 at 0x154b2a3).
/// The caller supplies the scheme. Socket display retains the port and writes
/// a nonzero IPv6 scope as a literal percent sign followed by decimal digits.
pub fn socket_url_suffix(address: std::net::SocketAddr) -> String {
    format!("://{address}/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_uses_the_low_two_bits_and_the_display_name_is_separate() {
        let routes = [
            (ApiUrl::Local, "Local"),
            (ApiUrl::XyzSandbox, "XyzSandbox"),
            (ApiUrl::XyzTestnet, "XyzTestnet"),
            (ApiUrl::Xyz, "Xyz"),
        ];
        for tag in 0..=u8::MAX {
            let (route, label) = routes[usize::from(tag) % 4];
            assert_eq!(ApiUrl::from_chain_tag(tag), route);
            assert_eq!(route.to_string(), label);
        }
    }

    #[test]
    fn fixed_and_socket_routes_skip_configuration() {
        for (route, url) in [
            (ApiUrl::Xyz, "https://api.hyperliquid.xyz/"),
            (ApiUrl::XyzTestnet, "https://api.hyperliquid-testnet.xyz/"),
            (ApiUrl::Local, "http://localhost:3001/"),
        ] {
            assert_eq!(route.base_url(|| panic!()), url);
        }
        for socket in ["192.0.2.1:0", "[2001:db8::1]:65535", "[fe80::1%3]:80"] {
            let route = ApiUrl::Custom(socket.parse().unwrap());
            assert_eq!(route.to_string(), "Custom");
            assert_eq!(route.base_url(|| panic!()), format!("http://{socket}/"));
        }
    }

    #[test]
    fn sandbox_keys_are_distinct_and_required() {
        let mut hosts = BTreeMap::from([
            ("WebSandbox".to_owned(), Ipv4Addr::new(192, 0, 2, 19)),
            (
                "WebSandboxPublic".to_owned(),
                Ipv4Addr::new(198, 51, 100, 37),
            ),
        ]);
        assert_eq!(
            ApiUrl::XyzSandbox.base_url(|| &hosts),
            "http://192.0.2.19:3001/"
        );
        assert_eq!(
            ApiUrl::XyzSandboxPublic.base_url(|| &hosts),
            "http://198.51.100.37:3001/"
        );
        assert_eq!(ApiUrl::XyzSandboxPublic.to_string(), "XyzSandboxPublic");
        for (key, route) in [
            ("WebSandbox", ApiUrl::XyzSandbox),
            ("WebSandboxPublic", ApiUrl::XyzSandboxPublic),
        ] {
            hosts.remove(key);
            hosts.insert(key.to_lowercase(), Ipv4Addr::LOCALHOST);
            assert!(std::panic::catch_unwind(|| route.base_url(|| &hosts)).is_err());
        }
    }
}
