include!("../../../src/node115-base/src/time/modified.rs");

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(modified_time as *const ());
}
