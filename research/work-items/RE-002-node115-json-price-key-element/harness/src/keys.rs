//! The key of a price source: one of two special prices, or an asset with the kind of its price.
use crate::kinds::{PriceKind, SpecialPrice};
use serde::Serialize;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetId(pub u64);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PriceKey {
    #[serde(rename = "s")] Special(SpecialPrice),
    #[serde(rename = "p")] Asset(AssetId, PriceKind),
}
