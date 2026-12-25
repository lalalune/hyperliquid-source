#![forbid(unsafe_code)]
#![allow(dead_code)]
//! MIT. RE-007 #3916: node #115 0x44d9510 (953 B), the FundingTracker constructor.
//! Field names and order are the 9 serde names #115 keeps for `struct FundingTracker`
//! (asset_to_premiums .. perp_to_funding_clamp); field types follow the RE-001 state harnesses
//! (trackers.rs). The constructor name and the key and value newtypes are inferences.
use indexmap::IndexMap;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::RandomState;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Perp(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ntl(pub u64);

/// Vector arm for small maps, B-tree arm for large ones (node115-base l1_map.rs shape).
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
}

/// Insertion-ordered map with the std random hasher.
pub struct SeqMap<K, V, S = RandomState>(pub IndexMap<K, V, S>);

impl<K, V, S: Default> Default for SeqMap<K, V, S> {
    fn default() -> Self {
        SeqMap(IndexMap::with_hasher(S::default()))
    }
}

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

impl FundingTracker {
    #[inline(never)]
    pub fn new() -> FundingTracker {
        FundingTracker {
            asset_to_premiums: L1Map::default(),
            override_impact_usd: SeqMap::default(),
            default_clamp: 0.0003,
            default_impact_usd: Ntl(6_000_000_000),
            hl_only_perps: BTreeSet::new(),
            use_binance_formula: false,
            perp_to_funding_multiplier: SeqMap::default(),
            perp_to_funding_interest_rate: SeqMap::default(),
            perp_to_funding_clamp: SeqMap::default(),
        }
    }
}

fn main() {
    black_box(FundingTracker::new as fn() -> FundingTracker);
}
