//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod books;
mod order;
mod state;
mod uncovered;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The two state layouts of the node: one member in front of `users` is 0xb70 bytes longer in the second one.
type Short = state::State<0x1a8>;
type Long = state::State<0xd18>;

fn main() {
    std::hint::black_box(uncovered::cancel_uncovered as fn(_, _, _, &mut Short));
    std::hint::black_box(uncovered::cancel_uncovered as fn(_, _, _, &mut Long));
}
