#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::process::exit(evm_rpc_api::read(&std::env::args().next().unwrap()) as i32) }
