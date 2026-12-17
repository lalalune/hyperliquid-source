//! RE-010 field-visitor harness (MIT).
//!
//! Two structs whose serde-derived field visitors node #115 holds three times each.
//! Field names and indices are read from the #115 bodies; field types are stand-ins.
#![forbid(unsafe_code)]
use serde::Deserialize;
use std::hint::black_box;

/// Order trigger: short names m / p / t with the long names as aliases.
#[derive(Deserialize)]
pub struct Trigger {
    #[serde(rename = "m", alias = "isMarket")]
    pub is_market: bool,
    #[serde(rename = "p", alias = "triggerPx")]
    pub trigger_px: u64,
    #[serde(rename = "t", alias = "tpsl")]
    pub tpsl: u8,
}

/// Two-field record, the struct written by the abci Local524 serializer.
#[derive(Deserialize)]
pub struct SpotGuard {
    pub spot_to_range: u64,
    pub ensure_order_bucket_guard: u8,
}

pub fn exercise_all(b: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Trigger>(black_box(b)).map(|v| v.trigger_px)));
    drop(black_box(rmp_serde::from_slice::<SpotGuard>(black_box(b)).map(|v| v.spot_to_range)));
}
