use alt_state_decode::{
    book::{Level, PerpMarket, SpotMarket},
    spot_qty, L1Map, Px,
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
consumers!(spot, spot_qty::Px, Level<SpotMarket>);
