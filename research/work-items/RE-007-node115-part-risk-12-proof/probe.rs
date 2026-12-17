// Emit actual reconstructed frames for comparison with decoded native stores.
use margin::{frame::Storage, Bound::*, Tree, LEAF_BYTES};
use std::collections::BTreeMap;

fn main() {
    let mut leaf = vec![0; LEAF_BYTES];
    leaf[0x168] = 8;
    leaf[0x1c2] = 1;
    let full = Tree::validate(16, 0, BTreeMap::from([(16, leaf)])).unwrap();
    let empty = Tree::validate(0, 0, BTreeMap::new()).unwrap();
    let mut slots = [[0; 40]; 3];
    slots[2][0] = 8;
    slots[0][0] = 8;
    slots[1][0] = 12;
    let tree = [1 << 63, 16, 0, 1];
    let ring = [3, 800, 2, 3];
    for (name, map, header, low, high) in [
        ("invalid", &full, tree, Excluded(8), Excluded(8)),
        ("absent", &empty, [1 << 63, 0, 0, 0], Unbounded, Unbounded),
        ("gap", &full, tree, Included(8), Excluded(8)),
        ("hit", &full, tree, Included(8), Included(8)),
        ("flat_gap", &full, ring, Excluded(8), Included(8)),
        ("seam", &full, ring, Included(8), Included(8)),
    ] {
        let mut out = [u64::MAX; 7];
        Storage {
            tree: map,
            slots: &slots,
        }
        .write_range(header, low, high, &mut out)
        .unwrap();
        println!("{name} {out:?}");
    }
}
