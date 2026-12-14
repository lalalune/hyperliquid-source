use net_utils::tcp::asynchronous::Stream;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(std::ptr::drop_in_place::<Option<Stream>> as *const ());
}
