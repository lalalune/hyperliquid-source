//! Keep separate entry points visible to LLVM in the offline comparison.
#[path = "../../../../src/net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;

use ip_semaphore::{IpSemaphore, LockSite};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(ip_semaphore::Pool::try_acquire_owned as *const ());
    std::hint::black_box(IpSemaphore::new as fn(String, usize, usize) -> IpSemaphore);
    std::hint::black_box(LockSite::run as *const ());
    std::hint::black_box(ip_semaphore::sample_one_in as *const ());
}
