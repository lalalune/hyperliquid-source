use std::error::Error;
use std::hint::black_box;
use std::net::IpAddr;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let input = black_box("example");
    let int = input.parse::<u64>().unwrap_err();
    let addr = input.parse::<IpAddr>().unwrap_err();
    black_box(&int as &dyn Error);
    black_box(&addr as &dyn Error);
    black_box(int.to_string());
    black_box(addr.to_string());
}
