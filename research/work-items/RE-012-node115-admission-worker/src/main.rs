//! Keep separate entry points visible to LLVM in the offline comparison.
#[path = "../../../../src/net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;

use ip_semaphore::{IpSemaphore, LockSite};
// Use the same shared symbols as the separate timed admission driver.
pub use ip_semaphore::timing::{Cadence, sample_one_in};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn roots() {
    std::hint::black_box(ip_semaphore::local_semaphore as *const ());
    std::hint::black_box(ip_semaphore::Pool::try_acquire_owned as *const ());
    std::hint::black_box(IpSemaphore::new as fn(String, usize, usize) -> IpSemaphore);
    std::hint::black_box(LockSite::run as *const ());
    std::hint::black_box(ip_semaphore::sample_one_in as *const ());
}
fn main() {
    roots()
}
