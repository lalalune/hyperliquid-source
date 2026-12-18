//! Keeps the writer of the library alive; nothing is executed against node 115.
use orderbook_hyperliquidity_points::named;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(named as fn(&_) -> _);
}
