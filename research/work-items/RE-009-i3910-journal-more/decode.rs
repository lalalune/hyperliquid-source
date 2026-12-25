#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn retain_entry() {
    std::hint::black_box((adapter::decode as *const (), adapter::retain as *const ()));
}
