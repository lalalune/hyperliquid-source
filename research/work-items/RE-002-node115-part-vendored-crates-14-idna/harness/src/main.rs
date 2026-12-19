//! Parses a URL the way the node's url 2.5.4 dependency does, so idna's UTS 46 to_ascii path is built with url as its only caller.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    black_box(url::Url::parse(&text).ok());
}
