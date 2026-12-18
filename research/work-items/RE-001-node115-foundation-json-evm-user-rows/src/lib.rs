// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{L1Map, User};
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

use alt_state_decode::Time;
#[derive(serde::Deserialize, Default)]
#[serde(default)]
pub struct EvmUserState {
    pub g: u64,
    pub t: usize,
    pub b: bool,
    #[serde(rename = "T")]
    pub timestamp: Time,
}
consumers!(evm, User, EvmUserState);
