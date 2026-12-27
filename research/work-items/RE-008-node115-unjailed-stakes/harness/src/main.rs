//! Keeps the compared function; never run.
mod stakes;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    black_box(stakes::unjailed as fn(_, _) -> _);
    black_box(stakes::total as fn(_) -> _);
}
