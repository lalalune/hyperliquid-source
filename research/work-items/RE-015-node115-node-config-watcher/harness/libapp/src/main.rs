#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let _ = std::hint::black_box(ncl::FirewallWatcher::new(std::hint::black_box(8)));
    let _ = std::hint::black_box(ncl::NodeConfigWatcher::new(std::hint::black_box(7)));
}
