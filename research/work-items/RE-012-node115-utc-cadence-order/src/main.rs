//! Entry points for the offline comparison of the UTC gate at 0x154ce40.
#[path = "../../../../src/net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(ip_semaphore::Pool::try_acquire_owned as *const ());
    std::hint::black_box(ip_semaphore::Cadence::tick as *const ());
}
