//! MessagePack readers of two state maps whose values own an optional buffer. The row vector comes from the length-hint helper of crate `state_map_b`.
#![forbid(unsafe_code)]
use family_b::{book, exch::Spot, misc::Range, spot_qty, trackers, votes::{MarginTableId, ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange}};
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
    read::<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>(b);
    read::<Spot, Option<Range>>(b);
    // Two more maps, not compared here: they only decide which code shares a codegen unit with the readers above.
    read::<MarginTableId, trackers::MarginTableSerde>(b);
    read::<spot_qty::Px, book::Level<book::SpotMarket>>(b);
}
