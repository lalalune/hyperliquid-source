#![forbid(unsafe_code)]
//! Independently authored Rust reconstruction of Hyperliquid node #115
//! `z_forks/hyper-fork` (upstream basis: `hyper 0.14.16`).
//!
//! Captures the binary-verified `+31`-line `src/client/connect/http.rs` patch
//! (`url_to_socket_addr: Option<BTreeMap<String, SocketAddr>>`, multi-match
//! panic at `http.rs:494:21`, and single-address override connection filter at
//! `http.rs:558:85`).

pub mod client;

use std::fmt;

/// Lightweight parsed HTTP/HTTPS URI representation used by `hyper-fork` and
/// `hyper-tls-fork` without external crates.io dependencies.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Uri {
    raw: String,
    scheme: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    path_and_query: String,
}

/// URI parsing error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvalidUri(pub String);

impl fmt::Display for InvalidUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid URI: {}", self.0)
    }
}

impl std::error::Error for InvalidUri {}

impl Uri {
    /// Parse a URI string into scheme, host, optional port, and path/query.
    pub fn parse(raw: impl Into<String>) -> Result<Self, InvalidUri> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(InvalidUri("empty URI".to_string()));
        }
        let (scheme, rest) = match raw.find("://") {
            Some(idx) if idx > 0 => (Some(raw[..idx].to_string()), &raw[idx + 3..]),
            Some(_) => return Err(InvalidUri("empty scheme".to_string())),
            None => (None, raw.as_str()),
        };

        let (authority, path_and_query) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };

        // A fragment (RFC 3986 §3.5) is neither path nor query, so it must
        // not leak into `path_and_query` (the HTTP request target). A
        // query-only URI likewise needs the same "/" path default as the
        // no-delimiter case above, e.g. `https://host?type=meta` is
        // `/?type=meta`, not `?type=meta`.
        let path_and_query = match path_and_query.split_once('#') {
            Some((before_fragment, _)) => before_fragment.to_string(),
            None => path_and_query,
        };
        let path_and_query = if path_and_query.is_empty() {
            "/".to_string()
        } else if path_and_query.starts_with('?') {
            format!("/{path_and_query}")
        } else {
            path_and_query
        };

        // Authority is `[userinfo@]host[:port]` (RFC 3986 §3.2): drop any
        // userinfo so `host()` returns the host, not `user:pass@host`. #115
        // links http 0.2.12, which rejects an authority ending in `@`.
        let authority = match authority.rsplit_once('@') {
            Some((_, "")) => return Err(InvalidUri("empty host after userinfo".to_string())),
            Some((_, host_port)) => host_port,
            None => authority,
        };

        let (host, port) = if authority.is_empty() {
            (None, None)
        } else if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open
                .find(']')
                .ok_or_else(|| InvalidUri("unterminated IPv6 host".to_string()))?;
            let host = after_open[..close].to_string();
            // An empty IP-literal (`https://[]/`) is not a host. Without
            // this, host() returned Some("") and slipped past the
            // hyper-tls MissingHost gate that rejects `https:///`.
            if host.is_empty() {
                return Err(InvalidUri("empty IPv6 host".to_string()));
            }
            let tail = &after_open[close + 1..];
            let port = if tail.is_empty() {
                None
            } else if let Some(port_str) = tail.strip_prefix(':') {
                Some(
                    port_str
                        .parse::<u16>()
                        .map_err(|_| InvalidUri("invalid port".to_string()))?,
                )
            } else {
                return Err(InvalidUri("invalid IPv6 authority suffix".to_string()));
            };
            (Some(host), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| InvalidUri("invalid port".to_string()))?;
            (if h.is_empty() { None } else { Some(h.to_string()) }, Some(port))
        } else {
            (Some(authority.to_string()), None)
        };

        Ok(Self {
            raw,
            scheme,
            host,
            port,
            path_and_query,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn scheme_str(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    pub fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    pub fn port_u16(&self) -> Option<u16> {
        self.port
    }

    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl std::str::FromStr for Uri {
    type Err = InvalidUri;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn userinfo_is_not_part_of_host() {
        let uri = Uri::parse("https://user:pass@api.hyperliquid.xyz:443/info").unwrap();
        assert_eq!(uri.host(), Some("api.hyperliquid.xyz"));
        assert_eq!(uri.port_u16(), Some(443));
        assert_eq!(uri.path_and_query(), "/info");

        let uri = Uri::parse("https://user@api.hyperliquid.xyz/info").unwrap();
        assert_eq!(uri.host(), Some("api.hyperliquid.xyz"));
        assert_eq!(uri.port_u16(), None);
    }

    #[test]
    fn empty_host_after_userinfo_is_rejected() {
        assert!(Uri::parse("https://@/info").is_err());
        assert!(Uri::parse("https://user:pass@/info").is_err());
    }

    #[test]
    fn empty_bracketed_host_is_rejected() {
        assert!(Uri::parse("https://[]/info").is_err());
        assert!(Uri::parse("https://[]:443/info").is_err());
        assert!(Uri::parse("https://user@[]/info").is_err());
    }

    #[test]
    fn fragment_is_not_part_of_path_and_query() {
        let uri = Uri::parse("https://api.hyperliquid.xyz/info?type=meta#section").unwrap();
        assert_eq!(uri.path_and_query(), "/info?type=meta");

        let uri = Uri::parse("https://api.hyperliquid.xyz?type=meta").unwrap();
        assert_eq!(uri.path_and_query(), "/?type=meta");

        let uri = Uri::parse("https://api.hyperliquid.xyz#section").unwrap();
        assert_eq!(uri.path_and_query(), "/");
    }

    #[test]
    fn plain_and_ipv6_hosts_unchanged() {
        let uri = Uri::parse("https://api.hyperliquid.xyz:443/info").unwrap();
        assert_eq!(uri.host(), Some("api.hyperliquid.xyz"));
        assert_eq!(uri.port_u16(), Some(443));

        let uri = Uri::parse("https://user@[::1]:8443/info").unwrap();
        assert_eq!(uri.host(), Some("::1"));
        assert_eq!(uri.port_u16(), Some(8443));
    }
}
