use revm_context_interface::result::InvalidTransaction;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub static DROP: unsafe fn(*mut InvalidTransaction) = std::ptr::drop_in_place;
