// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::L1Map;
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
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unvalidated<T>(pub T);
consumers!(narrow, Unvalidated<String>, Unvalidated<u32>);
consumers!(wide, Unvalidated<String>, Unvalidated<u64>);
