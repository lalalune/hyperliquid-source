use crate::l1_map::L1Map;
use indexmap::IndexMap;
use serde::{Serialize, Serializer};
use std::collections::BTreeSet;
use std::hash::RandomState;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Perp(pub usize);

#[derive(Serialize, Clone, Copy, Default)]
pub struct Ntl(pub u64);

pub struct SeqMap<K, V, S = RandomState>(pub IndexMap<K, V, S>);

impl<K: Serialize, V: Serialize, S> Serialize for SeqMap<K, V, S> {
    #[inline]
    fn serialize<Z: Serializer>(&self, s: Z) -> Result<Z::Ok, Z::Error> {
        indexmap::map::serde_seq::serialize(&self.0, s)
    }
}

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
pub struct BigBool {
    pub a0: L1Map<Perp, Vec<f64>>,
    pub a1: SeqMap<Perp, Ntl>,
    pub a2: f64,
    pub a3: Ntl,
    pub a4: BTreeSet<Perp>,
    pub b1: bool,
    pub b2: bool,
    pub b3: bool,
    pub m1: SeqMap<Perp, f64>,
    pub m2: SeqMap<Perp, f64>,
}

pub fn run() {
    crate::emit::<FundingTracker>();
    crate::emit::<BigBool>();
}
