#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    p01wg_eq::anchor();
    p01wg_eq::anchor2();
    p01wg_dist::anchor3();
}
