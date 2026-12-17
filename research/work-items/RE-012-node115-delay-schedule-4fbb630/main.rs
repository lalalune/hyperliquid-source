#![feature(likely_unlikely)]
mod connections;
mod profiled_mutex;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let f = connections::delay_schedule;
    std::hint::black_box(f as *const ());
}
