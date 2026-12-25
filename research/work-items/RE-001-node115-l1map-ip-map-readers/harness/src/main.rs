//! Driver: the readers are compiled as a library, so that the vector growth is a shared generic called through a slot.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    rdr::run(std::env::args().nth(1).unwrap_or_default().as_bytes());
}
