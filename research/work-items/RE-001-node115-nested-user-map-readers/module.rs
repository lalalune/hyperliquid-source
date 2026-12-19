pub use state_map_b::L1Map;
macro_rules! save {
    ($name:ident, $t:ty) => {
        pub mod $name {
            use super::*;
            pub type Value = L1Map<u64, $t>;
            pub type Row = (User, Value);
            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }
            pub fn collect(rows: Vec<Row>) -> Option<L1Map<User, Value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}
save!(medium, [u64; 11]);
save!(large, [u64; 13]);
save!(small, u64);
