//! Driver of the `bc` harness library: it only keeps the functions reachable. Nothing is run.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(bc::drive as usize);
    std::hint::black_box(bc::mk as usize);
    std::hint::black_box(bc::send as usize);
    std::hint::black_box(bc::dtx as usize);
    std::hint::black_box(bc::drive2 as usize);
    std::hint::black_box(bc::drive3 as usize);
    std::hint::black_box(bc::drive4 as usize);
    std::hint::black_box(bc::drive5 as usize);
}
