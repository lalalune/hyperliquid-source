//! URL origin helper compared with node 115 0x15a05e0 (next to the base http_client constructor).
//! Static analysis only; the binary is never run. MIT.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::fmt::Write;
use std::hint::black_box;

/// "scheme://host[:port]" of a URL.
pub fn base_url(url: &str) -> anyhow::Result<String> {
    let url = url::Url::parse(url)?;
    let mut s = format!("{}://{}", url.scheme(), url.host_str().unwrap_or_default());
    if let Some(port) = url.port() {
        let _ = write!(s, ":{}", port);
    }
    Ok(s)
}

fn main() {
    // Called through a pointer so the function keeps its own symbol and returns its sret pointer.
    let f: fn(&str) -> anyhow::Result<String> = base_url;
    black_box(black_box(f)(black_box("https://a.b:1/c")).ok());
}
