use alt_state_decode::{CValidator, L1Map, UserUsd, Validator, ValidatorState, ValueState, H160};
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
pub type Votes = ValueState<Validator, H160, ()>;
consumers!(val, CValidator, ValidatorState);
consumers!(vote, UserUsd, Votes);
