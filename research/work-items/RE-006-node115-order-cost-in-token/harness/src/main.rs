//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
use exchange::{far, near};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(l1::spot_meta::SpotMeta::convert_down as fn(&_, _, _, _) -> _);
    black_box(near::cost::spot as fn(&_, &[_], _) -> _);
    black_box(near::cost::perp as fn(&_, &[_], _) -> _);
    black_box(far::cost::perp as fn(&_, &[_], _) -> _);
}
