//! Removal and splitting.
use btree_row_layouts::*;
use std::collections::BTreeMap;

fn main() {
    emit!([retain] {
        u8 => BTreeMap<u64, u64>;
    });
    emit!([retain remove] {
        Wide => Two<[u64; 2], OutOfLine<9>>;
    });
    emit!([retain split] {
        (i32, i32, i32) => Vec<OutOfLine<41>>;
    });
    emit!([split build] {
        i32 => (u64, u64);
        (i32, u32, u32) => [u64; 3];
        u64 => [u64; 11];
    });
}
