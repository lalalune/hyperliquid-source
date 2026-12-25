//! Independent model of node #115 code: only the machine code is compared, names are descriptive. Compiled, never run.
#![allow(dead_code)]
mod state;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(lookup::discard as fn(_));
    state::keep::<0>();
    state::keep::<0xb70>();
}
