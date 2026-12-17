#[path = "tree.rs"]
mod tree;
use std::collections::{BTreeMap, HashMap};
use tree::*;
fn main() {
    for (n, mode) in [
        (12, 0),
        (13, 1),
        (63, 2),
        (145, 0),
        (400, 1),
        (1024, 2),
        (1800, 3),
        (2048, 4),
    ] {
        let mut image = vec![0; 40];
        image[7] = 128;
        image[32] = 91;
        let mut map = BTreeMap::new();
        let mut keys: Vec<u64> = (0..n).map(|i| i * 2).collect();
        let mut seed = 27u64;
        let mut shuffle = |v: &mut Vec<u64>| {
            for i in 1..v.len() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                v.swap(i, (seed >> 32) as usize % (i + 1));
            }
        };
        if mode >= 3 {
            shuffle(&mut keys);
        }
        for &k in &keys {
            let mut row = [0u8; 64];
            for i in 1..8 {
                row[i * 8..i * 8 + 8]
                    .copy_from_slice(&(k.rotate_left(i as u32) * 7 + i as u64).to_le_bytes());
            }
            map.insert(k, row);
            upsert_growing(&mut image, 8, k, row).unwrap();
        }
        match mode {
            1 => keys.reverse(),
            2 | 3 => shuffle(&mut keys),
            4 => keys.sort(),
            _ => (),
        }
        let mut tree = RemovalTree::new(image).unwrap();
        let mut ids = HashMap::new();
        let mut reverse = HashMap::new();
        let (mut checked, mut internal, mut collapse) = (0, 0, 0);
        let mut height = tree.image()[16];
        let start = height;
        for key in [u64::MAX, 1].into_iter().chain(keys) {
            if matches!(
                search(tree.image(), 8, key),
                Some(Entry::Occupied { height: 1.., .. })
            ) {
                internal += 1;
            }
            assert_eq!(tree.remove(key), map.remove(&key));
            assert_eq!(tree.len(), map.len());
            assert_eq!(tree.image()[32], 91);
            if height != tree.image()[16] {
                height -= 1;
                collapse += 1;
                assert_eq!(height, tree.image()[16]);
            }
            let mut iter = map.iter();
            consume_order(tree.image(), |v| {
                if let Visit::Row {
                    node,
                    slot,
                    key,
                    bytes,
                    ..
                } = v
                {
                    let (k, row) = iter.next().unwrap();
                    assert_eq!((key, &bytes), (*k, row));
                    // Check the compiler's own key/value stride and persistent allocation
                    // identity via addresses of live references only. No pointer dereference.
                    let base = row.as_ptr() as usize - 64 * slot;
                    assert_eq!(k as *const u64 as usize - base, 0x2c8 + slot * 8);
                    assert_eq!(*ids.entry(node).or_insert(base), base);
                    assert_eq!(*reverse.entry(base).or_insert(node), node);
                    checked += 1;
                }
            })
            .unwrap();
            assert!(iter.next().is_none());
        }
        assert!(tree.is_empty());
        println!(
            "n={n} order={mode} start_height={start} internal={internal} collapses={collapse} nodes={} live_rows={checked}",
            ids.len()
        );
    }
}
