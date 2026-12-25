//! RE-011 #3922. Constructor of the profiled expensive-call limiter at 0x16eeaa0.
//! Compile only. The observer interface and mutex are the RE-012 comparison model.
#[path = "../net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;
pub use observer_layout as observer;

#[allow(dead_code)]
mod limiter;
#[allow(dead_code)]
mod permit_pools;

use ip_semaphore::{IpSemaphore, LockSite, ProfiledMutex};
use node115_base::runtime_utils::TrackedFile;
use permit_pools::{PermitPools, PoolConfig};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Limiter = PermitPools<TrackedFile<[PoolConfig; 2]>, tokio::sync::Semaphore>;
const _: () = assert!(std::mem::size_of::<Limiter>() == 0x88);

// Distinct caller locations keep the track_caller entry point out of line.
#[inline(never)]
pub fn from_config(value: Limiter) -> ProfiledMutex<Limiter> {
    ProfiledMutex::new(value)
}

#[inline(never)]
pub fn from_alternate_site(value: Limiter) -> ProfiledMutex<Limiter> {
    ProfiledMutex::new(value)
}

fn main() {
    black_box(from_config as fn(Limiter) -> _);
    black_box(from_alternate_site as fn(Limiter) -> _);
    black_box(std::ptr::drop_in_place::<Limiter> as unsafe fn(*mut Limiter));
    black_box(ip_semaphore::Pool::try_acquire_owned as *const ());
    black_box(IpSemaphore::new as fn(&str, usize, usize) -> IpSemaphore);
    black_box(ip_semaphore::Pool::new as fn(usize, usize, &str) -> ip_semaphore::Pool);
    black_box(LockSite::run as *const ());
    black_box(ip_semaphore::sample_one_in as *const ());
}
