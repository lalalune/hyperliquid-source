// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{agents::MultiSigSigners, L1Map, Proposal, User};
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
consumers!(multi, User, MultiSigSigners);
consumers!(proposal, L1TxHash, Proposal);
#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct L1TxHash(pub alt_state_decode::Hash32);
