#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(hl_re006_filter_collect_lib::filter_collect_order_ids as *const ());
}
