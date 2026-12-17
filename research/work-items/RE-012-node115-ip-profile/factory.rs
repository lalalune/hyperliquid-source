extern crate observer;
use node115_base::lock_id::CodeLocation;
#[path = "../../../src/net-utils/src/ip_semaphore/profile.rs"]
mod profile;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn roots() {
    std::hint::black_box(profile::Profile::new as *const ());
}
