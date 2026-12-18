// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_evm_decode::state::L1Map;
use alt_evm_primitives::{B256, U256};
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
consumers!(rows, BlockNumber, B256);
#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub struct BlockNumber(pub U256);
impl<'de> serde::Deserialize<'de> for BlockNumber {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        U256::deserialize(d).map(Self)
    }
}
