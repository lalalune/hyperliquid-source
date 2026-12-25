//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
mod solvency;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(solvency::check as fn(_, _, _, _, _, _, _) -> _);
}
