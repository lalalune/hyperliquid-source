use super::*;
use crate::qty::Ntl;
use serde::Deserialize;
use std::collections::BTreeMap;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxLeverage(pub std::num::NonZeroU8);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTier {
    pub lower_bound: Ntl,
    pub max_leverage: MaxLeverage,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMarginTable {
    pub description: String,
    pub margin_tiers: Vec<RawMarginTier>,
}
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type")]
pub enum Tagged {
    Deploy(Deploy),
    Other(RawMarginTier),
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Deploy {
    InsertMarginTable(u64, RawMarginTable),
    Other(u64),
}
pub fn exercise(b: &[u8]) {
    if let Ok(v) = rmp_serde::from_slice::<(u64, RawMarginTable)>(b) {
        ser(&v);
        ser(&v.1);
        if let Some(first) = v.1.margin_tiers.first() {
            ser(first);
        }
        ser(&Tagged::Deploy(Deploy::InsertMarginTable(v.0, v.1.clone())));
        ser(&BTreeMap::from([(v.0, v.1)]));
    }
}
