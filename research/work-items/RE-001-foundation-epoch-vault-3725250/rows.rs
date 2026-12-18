use alt_state_decode::{trackers::VaultUserState, CSigner, L1Map, Round, User};
use std::collections::BTreeSet;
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
consumers!(epoch, Round, BTreeSet<CSigner>);
consumers!(vault, User, VaultUserState);
