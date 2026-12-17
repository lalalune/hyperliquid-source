//! Offline comparison of the node #115 IpSemaphore constructor at 0x47710e0.
//! The shared module is compiled with the observer layout below.
#[path = "../../../../src/net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;

pub use observer_layout as observer;

use ip_semaphore::{IpSemaphore, LockSite};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(ip_semaphore::Pool::try_acquire_owned as *const ());
    std::hint::black_box(IpSemaphore::new as fn(&str, usize, usize) -> IpSemaphore);
    std::hint::black_box(ip_semaphore::Pool::new as fn(usize, usize, &str) -> ip_semaphore::Pool);
    std::hint::black_box(LockSite::run as *const ());
    std::hint::black_box(ip_semaphore::sample_one_in as *const ());
}
