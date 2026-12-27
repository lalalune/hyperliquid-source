//! Keeps the compared function; never run.
mod history;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    black_box(history::latest_of as fn(_, _) -> _);
    black_box(history::owners as fn(_) -> _);
}
