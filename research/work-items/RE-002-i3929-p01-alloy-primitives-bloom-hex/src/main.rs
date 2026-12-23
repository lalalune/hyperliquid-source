use evm_rpc_api::*;
use alloy_primitives::Bytes;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(module(std::env::args().count() as u64)); let f: alloy_rpc_types_eth::Filter = std::hint::black_box(Default::default()); std::hint::black_box(blooms(&f)); let mut b = alloy_primitives::Bloom::default(); let a: alloy_primitives::Address = std::hint::black_box(alloy_primitives::Address::ZERO); raw_log_bloom(&mut b, a, std::hint::black_box(&[])); std::hint::black_box(b); std::hint::black_box(addr_debug(&a)); std::hint::black_box(addr_dyn_debug(&a)); let y: Bytes = std::hint::black_box(Bytes::new()); std::hint::black_box(bytes_dyn_debug(&y)); let h = std::hint::black_box(alloy_primitives::B256::ZERO); std::hint::black_box(b256_dyn_debug(&h)); let p = std::hint::black_box(alloy_sol_types::Panic { code: alloy_primitives::U256::ZERO }); std::hint::black_box(panic_display(&p)); }
