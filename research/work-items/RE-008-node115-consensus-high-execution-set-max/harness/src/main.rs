use execution_set_max::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    instantiate_collections();
    let rows = black_box([(0, Set::new()), (1, Set::new())]);
    black_box(best(&rows));
    black_box(black_box(compare_rows)(&mut (), &&rows[0], &&rows[1]));
}
