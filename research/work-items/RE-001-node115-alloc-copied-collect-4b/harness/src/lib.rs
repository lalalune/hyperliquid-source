//! Vec<[u8; 4]>::from_iter(slice.iter().copied()) kept out of line, as in node 115 0x2360050 and 0x5ba1c90.
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[inline(never)]
fn collect(s: &[[u8; 4]]) -> Vec<[u8; 4]> {
    s.iter().copied().collect()
}

#[unsafe(no_mangle)]
pub fn drive(s: &[[u8; 4]]) -> usize {
    black_box(collect(black_box(s))).len()
}
