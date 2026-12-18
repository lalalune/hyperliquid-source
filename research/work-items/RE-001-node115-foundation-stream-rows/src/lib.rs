use alt_state_decode::{
    oracle_hip3::{MedianStreamTracker, ReferenceOracleKey},
    L1Map, Px, User,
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
use alt_state_decode::{small::LatestValue, CValidator};
pub type Samples = L1Map<CValidator, LatestValue<f64>>;
consumers!(nested, User, Samples);
consumers!(oracle, ReferenceOracleKey, MedianStreamTracker<Px>);
