//! RE-009 probe (MIT): two Vec literal constructors called from the abci root enum window 0x59d7fe0.
//! The element is a 24-byte value whose stored word is the niche 0x8000000000000001; Option<Option<String>>
//! is a stand-in with that encoding (None of the outer Option).
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn two() -> Vec<Option<Option<String>>> {
    vec![None, None]
}

#[inline(never)]
pub fn four() -> Vec<Option<Option<String>>> {
    vec![None, None, None, None]
}

fn main() {
    black_box(two as fn() -> _);
    black_box(four as fn() -> _);
}
