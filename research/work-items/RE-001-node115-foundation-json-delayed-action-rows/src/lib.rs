// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use family_b::{misc::DelayedAction, L1Map};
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
consumers!(rows, Time, Vec<DelayedAction>);
#[derive(serde::Deserialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Time(pub chrono::NaiveDateTime);
const _: () = assert!(std::mem::size_of::<DelayedAction>() == 328);
