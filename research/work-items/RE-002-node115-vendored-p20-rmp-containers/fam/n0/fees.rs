use crate::wrap::*;
use serde::Serialize;

#[derive(Serialize, Default)]
pub struct Fees {
    pub r: FeeRateMapSerde,
    pub b: f64,
    pub t: u64,
}
