//! Driver of the direct spot flows. Compiled and compared only; the program is never run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    l1::keep();
    hl_re004_moves_l1::anchor_all();
}
