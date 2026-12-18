#![forbid(unsafe_code)]
//! Hyperliquidity order-size points, reconstructed from the node 115 writers.
//! Field names, order, skips and offsets are read from node 115; type names are inferred.
use node115_alt_trading_action_serialize::types::is_default;
use serde::Serialize;

#[derive(Serialize)]
pub struct Px(pub u64);
#[derive(Serialize)]
pub struct Sz(pub u64);

/// One point: an optional `o` (skipped when it equals its default) and a price `p`.
#[derive(Serialize)]
pub struct Point {
    #[serde(skip_serializing_if = "is_default")]
    pub o: Option<u64>,
    pub p: Px,
}

#[derive(Serialize)]
pub struct OrderSzPoints {
    pub order_sz: Sz,
    pub points: Vec<Point>,
}

/// Instantiated in this crate: instantiated in the binary instead, `Point` is inlined into its sequence writer.
pub fn named(v: &Vec<(u64, OrderSzPoints)>) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(v)
}
