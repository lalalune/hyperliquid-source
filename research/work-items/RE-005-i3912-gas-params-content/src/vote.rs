//! Build devices: variants that use the same field types. They give the shared writers their other callers.
use crate::gas::GasAuctionChangeParams;
use crate::unvalidated::Unvalidated;
use serde::Serialize;
use std::num::NonZeroU64;

#[derive(Serialize)]
pub enum GasAuctionName {
    H,
    R,
    S,
}

#[derive(Serialize)]
pub enum GasAuctionChange {
    D,
    E(GasAuctionChangeParams),
}

#[derive(Serialize)]
pub struct Other {
    pub k: Option<Unvalidated<u64>>,
    pub n: Unvalidated<u64>,
    pub p: Unvalidated<u64>,
    pub q: Option<Unvalidated<u64>>,
}

#[derive(Serialize)]
pub enum VoteGlobalAction {
    F(GasAuctionName, GasAuctionChange),
    N {
        s: Option<Unvalidated<NonZeroU64>>,
        j: Option<Unvalidated<NonZeroU64>>,
    },
    UU {
        mti: Option<Unvalidated<u64>>,
        mdo: Option<Unvalidated<u64>>,
        x: Unvalidated<u64>,
        y: Unvalidated<u64>,
    },
    R(bool, Other),
    Probe(bool, GasAuctionChangeParams),
    Probe2(bool, GasAuctionChange),
}
