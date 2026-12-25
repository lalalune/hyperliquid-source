//! Outgoing HTTPS/TLS connector backed by OpenSSL via `native-tls` and `tokio-native-tls`.
//!
//! Node #115 links `libssl.so.3` and `libcrypto.so.3` (`OPENSSL_3.0.0`) through
//! `native-tls` 0.2.12, `tokio-native-tls` 0.3.1, `openssl` 0.10.72, `openssl-sys` 0.9.107,
//! and `openssl-probe` 0.1.5 (RE-002 #11387).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug)]
pub enum TlsClientError {
    InvalidUrl(String),
    InvalidCertificate(String),
    ConnectorBuild(String),
    Handshake(String),
    Io(std::io::Error),
}

impl fmt::Display for TlsClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid https url: {msg}"),
            Self::InvalidCertificate(msg) => write!(f, "invalid certificate: {msg}"),
            Self::ConnectorBuild(msg) => write!(f, "tls connector build failed: {msg}"),
            Self::Handshake(msg) => write!(f, "tls handshake failed: {msg}"),
            Self::Io(err) => write!(f, "tls io error: {err}"),
        }
    }
}

impl std::error::Error for TlsClientError {}

impl From<std::io::Error> for TlsClientError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Parse an `https://` URL for an outgoing HTTP/1.1-over-TLS request.
pub fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl, TlsClientError> {
    match parse_url(url)? {
        (true, parsed) => Ok(parsed),
        (false, _) => Err(TlsClientError::InvalidUrl(
            "scheme must be https://".to_string(),
        )),
    }
}

/// Parse an `https://` (true) or `http://` (false) URL; the default ports are 443 and 80.
pub(crate) fn parse_url(url: &str) -> Result<(bool, ParsedHttpsUrl), TlsClientError> {
    let (https, rest, default_port) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest, 443)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest, 80)
    } else {
        return Err(TlsClientError::InvalidUrl(
            "scheme must be https:// or http://".to_string(),
        ));
    };
    if rest.is_empty() || rest.bytes().any(|b| b == b'\r' || b == b'\n' || b == b' ') {
        return Err(TlsClientError::InvalidUrl(
            "empty authority or illegal whitespace".to_string(),
        ));
    }

    // A fragment is client-side only: it is never part of the authority and
    // must not be sent in the request target.
    let rest = rest.split('#').next().unwrap_or("");
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        // A query with no path still targets `/`, e.g. `https://host?x=1`.
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(TlsClientError::InvalidUrl(
            "missing host or unsupported userinfo".to_string(),
        ));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| TlsClientError::InvalidUrl("unterminated IPv6 host".to_string()))?;
        let host = &after_open[..close];
        let tail = &after_open[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| TlsClientError::InvalidUrl("invalid port".to_string()))?
        } else {
            return Err(TlsClientError::InvalidUrl(
                "unexpected characters after IPv6 host".to_string(),
            ));
        };
        (host, port)
    } else if let Some(colon) = authority.rfind(':') {
        let host = &authority[..colon];
        let port = authority[colon + 1..]
            .parse::<u16>()
            .map_err(|_| TlsClientError::InvalidUrl("invalid port".to_string()))?;
        (host, port)
    } else {
        (authority, default_port)
    };

    if host.is_empty() {
        return Err(TlsClientError::InvalidUrl("empty host".to_string()));
    }
    if port == 0 {
        return Err(TlsClientError::InvalidUrl(
            "port must be non-zero".to_string(),
        ));
    }

    Ok((
        https,
        ParsedHttpsUrl {
            host: host.to_string(),
            port,
            path_and_query: path_and_query.to_string(),
        },
    ))
}

/// `Host` header value for a parsed URL: an IPv6 literal host (stored without
/// brackets by [`parse_url`]) must be bracketed again, or the port is
/// indistinguishable from the address (`::1:8443`). Mirrors
/// `http_client::authority`.
pub(crate) fn host_header(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Configuration for an outgoing OpenSSL-backed TLS connector.
#[derive(Debug, Clone)]
pub struct HttpsConnectorConfig {
    pub extra_root_certs_pem: Vec<Vec<u8>>,
    pub extra_root_certs_der: Vec<Vec<u8>>,
    pub danger_accept_invalid_certs: bool,
}

impl Default for HttpsConnectorConfig {
    fn default() -> Self {
        Self {
            extra_root_certs_pem: Vec::new(),
            extra_root_certs_der: Vec::new(),
            danger_accept_invalid_certs: false,
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_imp {
    use super::{HttpsConnectorConfig, TlsClientError, parse_https_url};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// Outgoing HTTPS/TLS connector wrapping `native-tls` 0.2.12 and `tokio-native-tls` 0.3.1.
    #[derive(Clone)]
    pub struct OutgoingTlsConnector {
        inner: tokio_native_tls::TlsConnector,
    }

    impl OutgoingTlsConnector {
        pub fn new() -> Result<Self, TlsClientError> {
            Self::from_config(&HttpsConnectorConfig::default())
        }

        pub fn from_config(config: &HttpsConnectorConfig) -> Result<Self, TlsClientError> {
            let mut builder = native_tls::TlsConnector::builder();
            // #115 keeps the native-tls version range: TLS 1.0 and up (RE-012-i11360-https-client).
            builder.danger_accept_invalid_certs(config.danger_accept_invalid_certs);
            for pem in &config.extra_root_certs_pem {
                let cert = native_tls::Certificate::from_pem(pem)
                    .map_err(|e| TlsClientError::InvalidCertificate(e.to_string()))?;
                builder.add_root_certificate(cert);
            }
            for der in &config.extra_root_certs_der {
                let cert = native_tls::Certificate::from_der(der)
                    .map_err(|e| TlsClientError::InvalidCertificate(e.to_string()))?;
                builder.add_root_certificate(cert);
            }
            let connector = builder
                .build()
                .map_err(|e| TlsClientError::ConnectorBuild(e.to_string()))?;
            Ok(Self {
                inner: tokio_native_tls::TlsConnector::from(connector),
            })
        }

        pub async fn connect(
            &self,
            domain: &str,
            stream: TcpStream,
        ) -> Result<tokio_native_tls::TlsStream<TcpStream>, TlsClientError> {
            self.inner
                .connect(domain, stream)
                .await
                .map_err(|e| TlsClientError::Handshake(e.to_string()))
        }

        pub async fn get_https_over_stream(
            &self,
            url: &str,
            stream: TcpStream,
        ) -> Result<Vec<u8>, TlsClientError> {
            let parsed = parse_https_url(url)?;
            let mut tls = self.connect(&parsed.host, stream).await?;
            let host_header = super::host_header(&parsed.host, parsed.port);
            let request = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                parsed.path_and_query, host_header
            );
            tls.write_all(request.as_bytes()).await?;
            tls.flush().await?;
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await?;
            let _ = tls.shutdown().await;
            Ok(response)
        }
    }

    /// Initialize and validate the default OpenSSL-backed `native-tls` connector offline.
    pub fn init_default_connector() -> Result<(), TlsClientError> {
        let _connector = OutgoingTlsConnector::new()?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux_imp::{OutgoingTlsConnector, init_default_connector};

#[cfg(test)]
mod tests {
    use super::{host_header, parse_https_url};

    #[test]
    fn host_header_brackets_ipv6_literals() {
        // parse_url stores the IPv6 host without brackets; the Host header
        // must put them back or the port merges into the address.
        let parsed = parse_https_url("https://[::1]:8443/info").unwrap();
        assert_eq!(host_header(&parsed.host, parsed.port), "[::1]:8443");
        let parsed = parse_https_url("https://[2001:db8::1]/info").unwrap();
        assert_eq!(host_header(&parsed.host, parsed.port), "[2001:db8::1]");
        assert_eq!(host_header("api.hyperliquid.xyz", 443), "api.hyperliquid.xyz");
        assert_eq!(host_header("api.hyperliquid.xyz", 8443), "api.hyperliquid.xyz:8443");
        assert_eq!(host_header("127.0.0.1", 8443), "127.0.0.1:8443");
    }
}
