use serde::Serialize;
use std::num::NonZeroU64;
fn absent(v: &Option<NonZeroU64>) -> bool {
    v.map_or(true, |_| false)
}
fn none(v: &Option<u64>) -> bool {
    v.map_or(true, |_| false)
}

#[derive(Serialize)]
pub struct BackstopLiquidatorTokenParams {
    #[serde(skip_serializing_if = "absent")]
    pub p: Option<NonZeroU64>,
    #[serde(rename = "P", skip_serializing_if = "absent")]
    pub upper: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "none")]
    pub c: Option<u64>,
}
