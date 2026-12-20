//! A second build of the same code for the clocked caller only.
//! Take addresses to preserve the ABI of the two distinct drop paths.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod diag;
pub mod rpc_prefix;
pub mod rpc_updates;

#[no_mangle]
pub fn retain() {
    diag::retain();
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<base::records::Liner> as *const ());
}
