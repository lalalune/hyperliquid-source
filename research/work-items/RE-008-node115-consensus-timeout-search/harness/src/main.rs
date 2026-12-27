//! Keeps the compared function; never run.
mod timeouts;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    black_box(timeouts::of_members as fn(_, _) -> _);
    black_box(timeouts::visit_votes as fn(_));
    black_box(timeouts::visit_rows as fn(_));
}
