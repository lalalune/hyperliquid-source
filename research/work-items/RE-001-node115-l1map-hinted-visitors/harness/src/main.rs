//! MessagePack readers of two state maps whose row vector comes from the length-hint helper of crate `state_map_b` (another module than the visitor).
#![forbid(unsafe_code)]
use alt_state_decode::mine::*;
use alt_state_decode::*;
use serde::Deserialize;
use state_map_b::L1Map;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn read<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(bytes: &'a [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<L1Map<K, V>>(bytes));
}

fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    let b = text.as_bytes();
    read::<CSigner, UniqueKeyState<(), CValidator, CValidator, ()>>(b);
    read::<OutcomeDeployer, exch::DeployerState>(b);
}
