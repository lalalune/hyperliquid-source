#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let n = ftypes::run() + tracker::run();
    std::process::exit(n as i32 & 1);
}
