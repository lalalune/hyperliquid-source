//! Gas auction changes inside the #115 validator vote on global settings (`VoteGlobalAction`).
//!
//! Recovered from node #115 code, not from source: the field names `d`, `s`, `i`, `m`, the variant
//! names `D` and `E` and the type names `GasAuctionChange` and `GasAuctionChangeParams` are the
//! strings the target serializers pass; the field types follow from how the target writes each
//! field (see README.md). What the letters stand for is unknown.
use serde::Serialize;
use std::num::NonZeroU64;

/// Value from outside that is checked after decoding; the target writes it as a newtype named `Unvalidated`.
#[derive(Serialize)]
pub struct Unvalidated<T>(pub T);

#[derive(Serialize)]
pub enum GasAuctionName {
    H,
    R,
    S,
}

#[derive(Serialize)]
pub struct GasAuctionChangeParams {
    pub d: Option<Unvalidated<NonZeroU64>>,
    pub s: Option<Unvalidated<u64>>,
    pub i: Option<Unvalidated<NonZeroU64>>,
    pub m: Unvalidated<u64>,
}

/// `D` is the unit variant with index 0 and `E` the newtype variant with index 1.
#[derive(Serialize)]
pub enum GasAuctionChange {
    D,
    E(GasAuctionChangeParams),
}

/// Fields of other vote payloads that share the generic writers below.
#[derive(Serialize)]
pub struct Other {
    pub k: Option<Unvalidated<u64>>,
    pub n: Unvalidated<u64>,
    pub p: Unvalidated<u64>,
    pub q: Option<Unvalidated<u64>>,
}

/// The part of the vote enum that reaches these types. `Probe` and `Probe2` are not target
/// variants: they give the parameter writer a second caller, as the target has one.
#[derive(Serialize)]
pub enum VoteGlobalAction {
    #[serde(rename = "b")]
    B_(u64),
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

/// The internally tagged action enum: its tuple variants are written through buffered `Content`.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    Noop(Noop),
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
}

#[derive(Serialize)]
pub struct Noop {}

pub fn to_json(action: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(action)
}
