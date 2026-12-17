#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use l1_devnull::{AbciState, run_all};
use std::hint::black_box;

fn main() {
    let st = black_box(AbciState {
        pad: [0; 5],
        height: 7,
    });
    run_all(&st, black_box("/dev/null"), black_box("a.rmp"));
}
