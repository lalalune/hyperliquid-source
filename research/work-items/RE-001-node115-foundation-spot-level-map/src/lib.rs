// SPDX-License-Identifier: MIT
use alt_state_decode::{
    book::{Level, PerpMarket, SpotMarket},
    L1Map, Px,
};
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<L1Map<$key, $value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}
consumers!(perp, Px, Level<PerpMarket>);
consumers!(spot, Price, Level<SpotMarket>);
#[derive(serde::Deserialize, PartialOrd, Ord, PartialEq, Eq)]
#[serde(transparent)]
pub struct Price(std::num::NonZeroI64);

pub fn read_price(input: &[u8]) -> Result<Price, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}
