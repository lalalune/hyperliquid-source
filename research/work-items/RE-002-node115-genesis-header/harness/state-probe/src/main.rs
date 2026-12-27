#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
fn main() {
    let g = bb(genesis::Genesis::default());
    bb(state::rest::genesis_state_root(&g));
    bb(state::keep());
}
