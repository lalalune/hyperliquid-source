//! Driver: keeps the conversion alive for the linker. It is compiled, never run.
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod error;
mod reply;

fn main() {
    black_box(reply::Reply::answer as fn(_, _) -> _);
    black_box(black_box(reply::Reply::Default).answer(black_box(true)));
}
