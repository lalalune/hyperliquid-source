//! Driver of the `tk` harness library: it only keeps the functions reachable. Nothing is run.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(tk::all());
}
