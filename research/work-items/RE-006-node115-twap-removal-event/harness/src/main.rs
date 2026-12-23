//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod removal;
mod state;
mod trace;
mod tracker;
mod view;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the instances reachable without letting LLVM see their arguments.
    use state::{LongState, ShortState};
    std::hint::black_box(removal::finish::<LongState> as fn(_, _, _, _, _, _));
    std::hint::black_box(removal::finish::<ShortState> as fn(_, _, _, _, _, _));
    std::hint::black_box(removal::finish_spot::<ShortState> as fn(_, _, _, _, _, _));
    std::hint::black_box(lookup::discard as fn(_));
}
