//! Four derived unit enums read with rmp_serde, whose __FieldVisitor::visit_bytes bodies are compared with node 115.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use serde::Deserialize;

#[derive(Deserialize)]
pub enum SpotMarkKind { Spot, Mark, ExternalPerp }

#[derive(Deserialize)]
pub enum EvmTxType { Legacy, Eip2930, Eip1559, Eip4844, Eip7702 }

#[derive(Deserialize)]
pub enum EvmBlockVersion { Reth115(u8) }

#[derive(Deserialize)]
pub enum NodeStreamRole { Evm, Broadcaster }

fn read<T: for<'a> Deserialize<'a>>(b: &[u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b));
    #[cfg(feature = "serde_json")]
    let _ = std::hint::black_box(serde_json::from_slice::<T>(b));
}

fn main() {
    let s = std::env::args().nth(1).unwrap_or_default();
    read::<SpotMarkKind>(s.as_bytes());
    read::<EvmTxType>(s.as_bytes());
    read::<EvmBlockVersion>(s.as_bytes());
    read::<NodeStreamRole>(s.as_bytes());
}
