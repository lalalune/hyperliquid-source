#![forbid(unsafe_code)]
//! Clean-room model of the per-dex exchange state writer of Hyperliquid node 115:
//! PerpDex { books, funding_tracker, twap_tracker, perp_to_annotation } and the
//! FundingTracker it contains, serialized with rmp_serde to_vec_named (FallibleWriter).
//! Field order, field offsets and the skip of an empty perp_to_annotation come from the
//! node 115 body at 0x4200e90 (keys loaded from .rodata, field count 3 or 4, offsets
//! +0x18 / +0x188 / +0x1e0). Book, TwapTracker and Annotation contents are stand-ins
//! with the node 115 sizes (0x120, 0x58, map value); their writers are out-of-line calls.
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;
use std::hint::black_box as keep;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod l1;
use l1::L1Map;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Perp(pub usize);
#[derive(Serialize, Clone, Copy)]
pub struct Ntl(pub u64);
mod exch {
    use serde::{Serialize, Serializer};
    pub struct SeqMap<K, V>(pub indexmap::IndexMap<K, V>);
    impl<K: Serialize, V: Serialize> Serialize for SeqMap<K, V> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(&self.0)
        }
    }
}
use exch::SeqMap;
#[derive(Serialize)]
pub struct FundingTracker {
    pub asset_to_premiums: L1Map<Perp, Vec<f64>>,
    pub override_impact_usd: SeqMap<Perp, Ntl>,
    pub default_clamp: f64,
    pub default_impact_usd: Ntl,
    pub hl_only_perps: BTreeSet<Perp>,
    pub use_binance_formula: bool,
    pub perp_to_funding_multiplier: SeqMap<Perp, f64>,
    pub perp_to_funding_interest_rate: SeqMap<Perp, f64>,
    pub perp_to_funding_clamp: SeqMap<Perp, f64>,
}
#[derive(Serialize)]
pub struct Book { pub a: [u64; 32], pub b: [u64; 4] }
#[derive(Serialize)]
pub struct Books(pub Vec<Book>);
mod book {
    use super::*;
#[derive(Serialize)]
pub struct TwapTracker {
    pub running_heap: std::collections::BinaryHeap<u64>,
    pub user_to_id_to_state: L1Map<[u8; 20], L1Map<u64, [u64; 6]>>,
    pub user_to_id_to_waiting: L1Map<[u8; 20], L1Map<u64, [u64; 5]>>,
}
}
use book::TwapTracker;
#[derive(Serialize)]
pub struct Annotation {
    pub l: u64,
    pub c: String,
    pub d: String,
    pub n: Option<String>,
    pub k: Vec<String>,
}
#[derive(Serialize)]
pub struct PerpDex {
    pub books: Books,
    pub funding_tracker: FundingTracker,
    pub twap_tracker: TwapTracker,
    #[serde(skip_serializing_if = "L1Map::is_empty")]
    pub perp_to_annotation: L1Map<Perp, Annotation>,
}
fn main() {
    // Build device: a second user of FundingTracker::serialize keeps it out of line,
    // as node 115 calls it (0x44da080) from 0x4200f87.
    keep(rmp_serde::to_vec_named::<FundingTracker> as *const ());
    keep(rmp_serde::to_vec_named::<PerpDex> as *const ());
}
