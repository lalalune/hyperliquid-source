//! MIT. Probe the initial callback before each consumer replaces it.
#[unsafe(no_mangle)]
pub fn exempt(_: &std::net::IpAddr) -> bool {
    cfg!(opposite)
}

// Re-evaluate the replacement policy separately from its default.
#[unsafe(no_mangle)]
pub fn private_v4(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_private(),
        std::net::IpAddr::V6(_) => false,
    }
}
