//! Keeps the compared functions; never run.
mod jail;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    black_box(jail::actions as fn(_, _, _, _) -> _);
    black_box(jail::discard as fn(_));
}
