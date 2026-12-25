//! Final crate: links the functions with thin LTO. Compiled, never run. MIT.
mod jem;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    black_box(base::ren::prepare as *const ());
    black_box(base::ren::dispatch as *const ());
    black_box(base::ren::Entry::start as *const ());
    black_box(base::ren::keep as *const ());
    black_box(base::ren::keep2 as *const ());
    black_box(base::text::words as *const ());
    black_box(base::text::summary as *const ());
}
