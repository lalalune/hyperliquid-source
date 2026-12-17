//! Preserve the insertion path independently of the worker diagnostic.
#[path = "../../../../../src/net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(ip_semaphore::local_semaphore as *const ());
}
