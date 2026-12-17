#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    if core::hint::black_box(false) {
        hl_i3929_sw1_lib::run_all();
    }
}
