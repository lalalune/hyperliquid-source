//! Driver of the deposit credit. Compiled and compared only; the program is never run.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    deposit::keep()
}
