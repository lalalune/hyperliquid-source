//! API base URL routing anchored to node #115 `base/src/api_url.rs` (`0x154afa0..0x154b3ac`).

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApiUrlKind {
    Mainnet,
    Testnet,
    WebSandbox,
}

impl ApiUrlKind {
    /// Base URL string matching node #115 `.rodata` fragments at `0x154afa0..0x154b3ac`.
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
