//! Building a tree from sorted rows whose values hold maps.
use btree_row_layouts::*;
use std::collections::BTreeMap;

fn main() {
    // Keep `dying_next` a separate function, as in the node.
    emit!([into_next] {
        u32 => [u64; 3];
        u64 => u64;
        u64 => [u64; 2];
    });
    emit!([unique insert] {
        u64 => Three<L1Map<u32, [u64; 3]>, L1Map<u64, u64>, BTreeMap<u64, [u64; 2]>>;
        i64 => Three<L1Map<u32, [u64; 3]>, L1Map<u64, u64>, BTreeMap<u64, [u64; 2]>>;
    });
}
