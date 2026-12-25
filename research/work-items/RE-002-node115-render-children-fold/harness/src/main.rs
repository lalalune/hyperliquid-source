//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod modify;
mod order;
mod render;
mod state;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // keep both instances reachable without letting LLVM see their arguments
    std::hint::black_box(modify::rewrite_events::<state::LongState> as fn(_, _));
    std::hint::black_box(modify::rewrite_events::<state::ShortState> as fn(_, _));
    std::hint::black_box(render::render::<render::Second> as fn(&state::Book, render::Entry) -> render::Row);
}
