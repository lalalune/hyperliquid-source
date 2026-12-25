//! Construct a profiled mutex with a zero-sized payload from two distinct call sites.
#[allow(dead_code, unused_imports)]
#[path = "../net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;
use ip_semaphore::ProfiledMutex;
pub use observer_layout as observer;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn first() -> ProfiledMutex<()> {
    ProfiledMutex::new(())
}
#[inline(never)]
fn second() -> ProfiledMutex<()> {
    ProfiledMutex::new(())
}

const _: () = assert!(std::mem::size_of::<ProfiledMutex<()>>() == 0x2d8);

fn main() {
    black_box(first as fn() -> ProfiledMutex<()>);
    black_box(second as fn() -> ProfiledMutex<()>);
}
