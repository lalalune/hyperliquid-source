#[path = "../../../src/node115-db/checkpoint-hash/dispatch.rs"]
mod dispatch;
use dispatch::fill;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(fill::<[u8; 32]> as *const ());
}
