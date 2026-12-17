//! Compile-only root for the node #115 write profile conversion.
use net_utils::ProfiledRwLock;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(ProfiledRwLock::<()>::without_write_sampling as *const ());
}
