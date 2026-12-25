//! Final crate: the request for the active index of a staging directory. Compiled, never run. MIT.
mod jem;
use anyhow::Result;
use base::{curl::{Body, Request}, Chain, Temp, SETTINGS};
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

/// Request with a timeout that is set after the other fields.
fn plain<B: Body>(url: &str, body: Option<B>, timeout: Option<u64>) -> Result<base::curl::Prepared<Temp>> {
    let mut request = Request { url, output: None, body, connect_timeout: None };
    request.connect_timeout = timeout;
    request.prepare::<Temp>()
}

struct Empty;
impl Body for Empty {
    #[track_caller]
    #[inline(never)]
    fn write(&self, path: &str) -> Result<()> {
        black_box((path, std::panic::Location::caller()));
        if black_box(false) { panic!() }
        black_box(Ok(()))
    }
}

/// Address below the configured server, or below the default server of the chain.
fn artifact_url(chain: Chain, path: &str) -> String {
    let base = SETTINGS.binaries_url.as_deref().unwrap_or(match chain {
        Chain::Local | Chain::Sandbox => "dummy-url",
        Chain::Testnet => "https://binaries.hyperliquid-testnet.xyz",
        Chain::Mainnet => "https://binaries.hyperliquid.xyz",
    });
    format!("{}/{}", base, path)
}

/// The index named by the file `active` in a staging directory of the binaries server.
#[inline(never)]
pub fn latest_remote_index(chain: Chain, directory: &str) -> Result<u64> {
    let url = artifact_url(chain, &format!("{directory}/active"));
    let text = base::output(plain::<Empty>(&url, None, None)?, &format!("latest_remote_index_{directory}"))?;
    let index = text.parse::<u64>()?;
    Ok(index)
}

fn main() {
    black_box(latest_remote_index as *const ());
}
