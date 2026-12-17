#![forbid(unsafe_code)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod amount;
fn main() {
    std::hint::black_box(amount::wire_size as *const ());
}
