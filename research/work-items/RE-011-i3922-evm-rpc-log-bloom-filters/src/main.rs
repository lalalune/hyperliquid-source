use evm_rpc_api::*;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(module(std::env::args().count() as u64)); let f: alloy_rpc_types_eth::Filter = std::hint::black_box(Default::default()); std::hint::black_box(blooms(&f)); }
