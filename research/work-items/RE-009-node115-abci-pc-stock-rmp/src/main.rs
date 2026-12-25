#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use deps_pc::*;
use std::hint::black_box;

fn main() {
    let n = std::env::args().count() as u64;
    let v = vec![(n, Pc { p: std::num::NonZeroU64::new(n), pp: std::num::NonZeroU64::new(n + 1), c: Some(n) })];
    let _ = black_box(named(black_box(&v)));
    let _ = black_box(compact(black_box(&v)));
    let _ = black_box(one_named(black_box(&v[0].1)));
    let _ = black_box(one_buffered(black_box(&v[0].1)));
}
