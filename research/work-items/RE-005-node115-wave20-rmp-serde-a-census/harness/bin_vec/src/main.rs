#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod unk;
mod bulk;
mod vecs;

fn main() {
    bulk::run_all();
    vecs::run_all();
}
