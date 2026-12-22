use evm_rpc_api::*;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(module(std::env::args().count() as u64)); let f: alloy_rpc_types_eth::Filter = std::hint::black_box(Default::default()); std::hint::black_box(blooms(&f)); let mut b = alloy_primitives::Bloom::default(); let a: alloy_primitives::Address = std::hint::black_box(alloy_primitives::Address::ZERO); raw_log_bloom(&mut b, a, std::hint::black_box(&[])); std::hint::black_box(b); std::hint::black_box(addr_debug(&a)); std::hint::black_box(addr_dyn_debug(&a)); }
