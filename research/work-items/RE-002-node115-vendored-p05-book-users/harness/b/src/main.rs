#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { alt_trading_json_decode::exercise_all(a[1].as_bytes()); }
}
