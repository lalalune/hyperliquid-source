#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() { deps_tasks::run(std::env::args().count() as u64 + 2); }
