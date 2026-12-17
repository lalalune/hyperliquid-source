#![allow(dead_code)]
#[path = "../../../src/node115-base/src/api_url.rs"]
mod api_url;
use api_url::ApiUrl;
use config::SETTINGS;
pub fn url(which: &ApiUrl) -> String {
    which.base_url(|| &SETTINGS.hosts)
}
pub fn argument(mode: u8) -> String {
    let which = ApiUrl::from_chain_tag(mode);
    format!("--api-url {which}")
}
fn main() {
    std::hint::black_box(<ApiUrl as std::fmt::Display>::fmt as *const ());
    std::hint::black_box(url as *const ());
    std::hint::black_box(argument as *const ());
}
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
