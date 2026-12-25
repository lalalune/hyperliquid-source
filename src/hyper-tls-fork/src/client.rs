//! Reconstructed `z_forks/hyper-tls-fork/src/client.rs` (`#115` `0x294f520`,
//! `0x15d09e0`, `0x16d82c0`).

use hyper_fork::client::{ConnectPlan, HttpConnector};
use hyper_fork::Uri;
use std::fmt;
use std::net::SocketAddr;

/// Error returned by `HttpsConnector` (`#115` string `"https required but URI was not https"` at `0x6247ac`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    HttpsOnly,
    MissingHost,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpsOnly => f.write_str("https required but URI was not https"),
            Self::MissingHost => f.write_str("URI is missing host"),
        }
    }
}

impl std::error::Error for Error {}

/// Classified connection route produced by `HttpsConnector::plan_route`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectionRoute {
    Tls { host: String, plan: ConnectPlan },
    PlainHttp { plan: ConnectPlan },
}

/// Reconstructed `hyper_tls_fork::HttpsConnector<T = HttpConnector>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpsConnector<T = HttpConnector> {
    force_https: bool,
    http: T,
}

impl HttpsConnector<HttpConnector> {
    pub fn new() -> Self {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        Self {
            force_https: false,
            http,
        }
    }
}

impl Default for HttpsConnector<HttpConnector> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HttpsConnector<T> {
    pub fn new_with_connector(http: T) -> Self {
        Self {
            force_https: false,
            http,
        }
    }

    pub fn https_only(&mut self, enable: bool) {
        self.force_https = enable;
    }

    pub fn is_https_only(&self) -> bool {
        self.force_https
    }

    pub fn http(&self) -> &T {
        &self.http
    }

    pub fn http_mut(&mut self) -> &mut T {
        &mut self.http
    }
}

impl HttpsConnector<HttpConnector> {
    /// Enforce the `#115` `HttpsConnector::call` scheme gate (`0x294f1a0`) and
    /// delegate socket address selection to `hyper-fork::HttpConnector`.
    pub fn plan_route(
        &self,
        dst: &Uri,
        dns_addrs: Vec<SocketAddr>,
    ) -> Result<ConnectionRoute, Error> {
        let is_https = dst
            .scheme_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("https"));

        if !is_https {
            if self.force_https {
                return Err(Error::HttpsOnly);
            }
            let plan = self.http.connect_plan(dst.as_str(), dns_addrs);
            return Ok(ConnectionRoute::PlainHttp { plan });
        }

        // #115 calls authority::host at 0x294f1e4, then trims brackets at
        // 0x294f2a2. Uri::parse has already separated those parts here.
        let host = dst.host().ok_or(Error::MissingHost)?.to_string();
        let plan = self.http.connect_plan(dst.as_str(), dns_addrs);
        Ok(ConnectionRoute::Tls { host, plan })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};

    fn v4(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port)
    }

    #[test]
    fn https_only_rejects_http_with_exact_node115_message() {
        let mut https = HttpsConnector::new();
        https.https_only(true);
        let uri = Uri::parse("http://api.hyperliquid.xyz/info").unwrap();
        let err = https.plan_route(&uri, vec![v4(80)]).unwrap_err();
        assert_eq!(err, Error::HttpsOnly);
        assert_eq!(err.to_string(), "https required but URI was not https");
    }

    #[test]
    fn plain_http_allowed_when_force_https_is_false() {
        let https = HttpsConnector::new();
        let uri = Uri::parse("http://127.0.0.1:3001/info").unwrap();
        let route = https.plan_route(&uri, vec![v4(3001)]).unwrap();
        assert!(matches!(route, ConnectionRoute::PlainHttp { .. }));
    }

    #[test]
    fn https_route_inherits_hyper_fork_socket_override() {
        let mut https = HttpsConnector::new();
        https.https_only(true);
        let mut overrides = BTreeMap::new();
        overrides.insert("api.hyperliquid.xyz".to_string(), v4(8443));
        https.http_mut().set_url_to_socket_addr(Some(overrides));

        let uri = Uri::parse("https://api.hyperliquid.xyz/info").unwrap();
        let route = https.plan_route(&uri, vec![v4(443)]).unwrap();
        match route {
            ConnectionRoute::Tls { host, plan } => {
                assert_eq!(host, "api.hyperliquid.xyz");
                assert_eq!(plan.addrs, vec![v4(8443)]);
                assert_eq!(
                    plan.override_notice.as_deref(),
                    Some("hyper-fork only trying 10.0.0.1:8443 on https://api.hyperliquid.xyz/info\n")
                );
            }
            ConnectionRoute::PlainHttp { .. } => panic!("expected TLS route"),
        }
    }

    #[test]
    fn tls_host_excludes_userinfo_but_override_uses_original_uri() {
        let mut https = HttpsConnector::new();
        https.https_only(true);
        let raw = "https://demo@Example.test:8443/a@b";
        https.http_mut().set_url_to_socket_addr(Some(BTreeMap::from([
            (raw.to_string(), v4(9443)),
        ])));
        let uri = Uri::parse(raw).unwrap();
        let ConnectionRoute::Tls { host, plan } = https.plan_route(&uri, vec![v4(443)]).unwrap()
        else {
            panic!("expected TLS route");
        };
        assert_eq!(host, "Example.test");
        assert_eq!(plan.addrs, vec![v4(9443)]);
    }

    #[test]
    fn tls_host_removes_ipv6_brackets_after_userinfo() {
        for raw in ["https://demo@[2001:db8::1]:443/", "https://[2001:db8::1]/"] {
            let uri = Uri::parse(raw).unwrap();
            let route = HttpsConnector::new().plan_route(&uri, vec![]).unwrap();
            assert!(matches!(route, ConnectionRoute::Tls { host, .. } if host == "2001:db8::1"));
        }
    }

    #[test]
    fn https_missing_host_rejected() {
        let https = HttpsConnector::new();
        let uri = Uri::parse("https:///no-host").unwrap();
        assert_eq!(https.plan_route(&uri, vec![]), Err(Error::MissingHost));
    }
}
