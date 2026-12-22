#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use std::hint::black_box;

fn main() {
    let _ = black_box(deps_bx::other::poke(black_box(3)) as u64 ^ deps_bx::other::bulk(black_box(4)));
    let v: Vec<u8> = std::env::args().map(|a| a.len() as u8).collect();
    let _ = black_box(deps_bx::from_bytes(black_box(&v)).map(|s| s.exchange.a[3]));
    let _ = black_box(deps_bx::from_rmp(black_box(&v)).map(|s| s.exchange.a[3]));
}
