//! Driver: the readers are compiled as a library, so that a shared generic is called through a slot.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    state_json::run(std::env::args().nth(1).unwrap_or_default().as_bytes());
}
