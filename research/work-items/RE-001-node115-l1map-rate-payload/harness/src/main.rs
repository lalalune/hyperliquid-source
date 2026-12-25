//! Driver: keeps one instance per row crate reachable. Only machine code is compared, nothing is executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    row_rate::keep();
    row_payload::keep();
}
