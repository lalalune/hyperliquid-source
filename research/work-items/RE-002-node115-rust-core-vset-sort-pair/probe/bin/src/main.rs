use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let mut rows = black_box(Vec::new());
    vset_pair_probe::rank(&mut rows, &black_box(Default::default()));
    black_box(rows);
}
