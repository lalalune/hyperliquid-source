//! Building a tree from sorted rows with the 608-byte value.
use btree_row_layouts::*;

fn main() {
    emit!([unique insert] {
        u64 => Report;
        u8 => Report;
        Outer => Report;
        u64 => Large<6>;
        i64 => Large<6>;
    });
}
