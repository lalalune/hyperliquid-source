#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { evm_rpc_probe::junk(); evm_rpc_probe::more_responses(); evm_rpc_probe::fillers(); std::hint::black_box(evm_rpc_probe::entry()); }
