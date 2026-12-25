#![forbid(unsafe_code)]

use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(action_wire_order_status::collect_order_statuses as *const ());
    black_box(action_wire_order_status::keep_drop_into_iter as *const ());
    black_box(action_wire_order_status::keep_drop_status_vec as *const ());
}
