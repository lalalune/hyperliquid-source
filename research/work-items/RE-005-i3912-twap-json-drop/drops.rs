mod galloc {
    use tikv_jemallocator::Jemalloc;
    #[global_allocator]
    static GLOBAL: Jemalloc = Jemalloc;
}
use model::Error;
#[no_mangle]
pub static INNER: unsafe fn(*mut model::Inner) = core::ptr::drop_in_place;
#[no_mangle]
pub static IO: unsafe fn(*mut std::io::Error) = core::ptr::drop_in_place;
#[no_mangle]
pub static OUTER: unsafe fn(*mut Error) = core::ptr::drop_in_place;
