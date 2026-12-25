//! Reader of the change of the gas auctions. Type and field layout as read from node #115; names other than
//! `GasAuctionChangeParams` and the texts in the node are descriptive.
use serde::{de::DeserializeOwned, Deserialize};
use std::{hint::black_box, num::NonZeroU64};

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvalidated<T>(pub T);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GasAuctionChangeParams {
    pub d: Option<Unvalidated<NonZeroU64>>,
    pub s: Option<Unvalidated<u64>>,
    #[serde(default)]
    pub i: Option<Unvalidated<NonZeroU64>>,
    pub m: Unvalidated<u64>,
}

/// A unit variant and a variant with the parameters; the variant names are not read by the compared function.
#[derive(Deserialize)]
pub enum GasAuctionChange {
    D,
    E(GasAuctionChangeParams),
}

#[derive(Deserialize)]
pub enum Name {
    H,
    R,
    S,
}

/// Stand-in for the action that holds the change.
#[derive(Deserialize)]
pub enum Action {
    F(Name, GasAuctionChange),
    Q(Unvalidated<u64>),
    M(Name, bool),
}

fn read<T: DeserializeOwned>(b: &[u8]) {
    let s = std::str::from_utf8(b).unwrap_or("");
    let _ = black_box(serde_json::from_str::<T>(s));
    let _ = black_box(serde_json::from_slice::<T>(b));
}

pub fn exercise_all(b: &[u8]) {
    read::<Action>(b);
    read::<Option<Action>>(b);
}
