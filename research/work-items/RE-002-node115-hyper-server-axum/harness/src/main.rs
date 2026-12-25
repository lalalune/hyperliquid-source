//! Driver of the `srv` harness library: it only keeps the server reachable. Nothing is run.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(srv::run as *const () as usize);
}
