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
consumers!(narrow, VoteKey, Unvalidated<u32>);
consumers!(wide, VoteKey, Unvalidated<u64>);
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct VoteKey(pub String);
impl<'de> serde::Deserialize<'de> for VoteKey {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Unvalidated::<String>::deserialize(d).map(|s| VoteKey(s.0))
    }
}
