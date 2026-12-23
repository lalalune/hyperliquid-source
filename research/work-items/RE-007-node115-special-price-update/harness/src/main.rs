//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod special_price;
mod state;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the instances reachable without letting LLVM see their arguments.
    use state::{LongState, ShortState};
    std::hint::black_box(ShortState::set_special_prices as fn(_, _, _) -> _);
    std::hint::black_box(LongState::set_special_prices as fn(_, _, _) -> _);
    std::hint::black_box(lookup::discard as fn(_));
    std::hint::black_box(number::discard as fn(_));
}
