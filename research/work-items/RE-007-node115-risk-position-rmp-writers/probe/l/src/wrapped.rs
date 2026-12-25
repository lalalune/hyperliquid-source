//! Probe types (feature `probes`): newtypes whose names the target passes to `serialize_newtype_struct` at run time, and the
//! seven names of an enum the target writes. Their own encoders match nothing in the target; see README.md.
use crate::{User, votes::SideMap, H160, Nonce};
use serde::Serialize;
use std::collections::{BTreeSet, VecDeque};

#[derive(Serialize)] pub struct NonceSet(pub VecDeque<Nonce>);
#[derive(Serialize)] pub struct UnvalidatedCollection<T>(pub T);
#[derive(Serialize)] #[serde(rename_all = "camelCase")] pub struct Named { pub named_outcomes: UnvalidatedCollection<Vec<(String, String)>> }
#[derive(Serialize)] pub struct Holder {
    pub a: UnvalidatedCollection<Vec<H160>>, pub b: UnvalidatedCollection<Vec<u64>>, pub c: UnvalidatedCollection<BTreeSet<u32>>,
    pub d: Vec<(H160, UnvalidatedCollection<BTreeSet<u32>>)>, pub e: Vec<(H160, UnvalidatedCollection<Vec<u64>>)>,
    pub f: Vec<(H160, NonceSet)>, pub g: Vec<(H160, SideMap<u64>)>, pub h: Vec<(User, SideMap<String>)>,
    pub i: Vec<(u64, SideMap<u64>)>, pub j: Vec<(u32, UnvalidatedCollection<BTreeSet<u32>>)>,
}
#[derive(Serialize)] pub enum Change {
    Addresses(UnvalidatedCollection<Vec<H160>>), Numbers(UnvalidatedCollection<Vec<u64>>), Assets(UnvalidatedCollection<BTreeSet<u32>>),
    Set { users: UnvalidatedCollection<Vec<H160>>, values: UnvalidatedCollection<Vec<u64>> },
}
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum AbstractionKind { Perp(crate::exch::Perp), Spot(crate::exch::Spot), Token(crate::Token), Pdi(crate::trackers::Pdi), ActivateDexAbstraction, ActivateUnifiedAccount, AllBoleTokens }
#[derive(Serialize)] pub struct KindHolder {
    pub a: crate::L1Map<AbstractionKind, u64>, pub b: std::collections::BTreeMap<AbstractionKind, u64>, pub c: Vec<(AbstractionKind, u64)>,
    pub d: (AbstractionKind, u64), pub e: AbstractionKind, pub f: Vec<AbstractionKind>, pub g: std::collections::BTreeMap<AbstractionKind, crate::Time>,
    pub h: crate::L1Map<AbstractionKind, crate::Time>, pub i: Vec<(AbstractionKind, crate::Time)>, pub j: std::collections::BTreeSet<AbstractionKind>,
}
pub fn run_all() {
    crate::all::<KindHolder>(); crate::all::<AbstractionKind>(); crate::all::<(AbstractionKind, u64)>();
    crate::all::<Holder>(); crate::all::<Named>(); crate::all::<Change>();
    crate::all::<UnvalidatedCollection<Vec<H160>>>(); crate::all::<NonceSet>(); crate::all::<SideMap<u64>>();
}
