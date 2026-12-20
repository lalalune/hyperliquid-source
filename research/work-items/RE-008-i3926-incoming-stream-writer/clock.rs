// Keep the clocked user and the two cleanup functions addressable.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

include!("stream.rs");

#[no_mangle]
pub fn clocked() {
    retain();
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<base::records::Liner> as *const ());
}
