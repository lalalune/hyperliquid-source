use std::hint::black_box;
use tracing_core::Event;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(Event::dispatch as fn(_, _));
}
