//! Offline roots for the native IP pool. Only the generated objects are read.
pub mod ip_semaphore;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(
        std::ptr::drop_in_place::<node115_base::record_writer::RecordWriter> as *const (),
    );

    use ip_semaphore::{IpSemaphore, LockSite, Pool};
    std::hint::black_box(Pool::new as fn(usize, usize, &str) -> Pool);
    std::hint::black_box(Pool::try_acquire_owned as *const ());
    std::hint::black_box(IpSemaphore::new as fn(String, usize, usize) -> IpSemaphore);
    std::hint::black_box(LockSite::run as *const ());
}
