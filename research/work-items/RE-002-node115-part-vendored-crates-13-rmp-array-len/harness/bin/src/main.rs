#![forbid(unsafe_code)]

use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    if let Some(a) = std::env::args().nth(1) {
        hl_node115_l1seq_ring_a::run(&a);
        hl_node115_l1seq_ring_c::run(&a);
        hl_node115_l1seq_ring_d::run(&a);
        hl_node115_l1seq_l1_a::run(&a);
        hl_node115_l1seq_l1_c::run(&a);
        hl_node115_l1seq_l1_d::run(&a);
    }
}
