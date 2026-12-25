use node115_abci::apply_block_115::HistoryMapRepr::{BTree, VecDeque as Ring};
use std::collections::{BTreeMap, VecDeque};

fn main() {
    let mut cases = 0;
    for n in 0..32u64 {
        let rows: BTreeMap<_, _> = (0..n).map(|i| (2 * i + 1, [i as u8; 32])).collect();
        let mut shapes = Vec::new();
        if n == 0 {
            shapes.push((false, 0, vec![]));
        }
        if n <= 11 {
            shapes.push((true, 0, vec![]));
        }
        if n >= 11 {
            for left in 5..=11 {
                if (5..=11).contains(&(n.saturating_sub(1 + left))) {
                    shapes.push((true, 1, vec![left as u8, (n - 1 - left) as u8]));
                }
                for mid in 5..=11 {
                    if (5..=11).contains(&(n.saturating_sub(2 + left + mid))) {
                        shapes.push((
                            true,
                            1,
                            vec![left as u8, mid as u8, (n - 2 - left - mid) as u8],
                        ));
                    }
                }
            }
        }
        assert!(!shapes.is_empty());
        for (has_root, height, counts) in shapes {
            for key in (0..=2 * n).chain([u64::MAX]) {
                let mut tree = BTree {
                    has_root,
                    height,
                    entries: rows.clone(),
                };
                let mut leaves = counts.clone();
                let mut q: VecDeque<_> = rows.clone().into_iter().collect();
                let old = match q.binary_search_by_key(&key, |r| r.0) {
                    Ok(i) => Some(std::mem::replace(&mut q[i].1, [254; 32])),
                    Err(i) => {
                        q.insert(i, (key, [254; 32]));
                        None
                    }
                };
                assert_eq!(
                    tree.publish_history_row(key, [254; 32], &mut leaves),
                    Some((old, None))
                );
                assert!(leaves.is_empty());
                let entries = q.iter().copied().collect();
                q.resize(q.capacity(), (0, [0; 32]));
                assert_eq!(
                    tree,
                    Ring {
                        cap: q.capacity() as u64,
                        head: q.as_slices().1.len() as u64,
                        entries
                    }
                );
                cases += 1;
            }
        }
    }
    // At exactly 32 the same update stays in the tree.
    let mut boundary = BTree {
        has_root: true,
        height: 1,
        entries: (0..32).map(|i| (i, [0; 32])).collect(),
    };
    let mut counts = vec![10, 10, 10];
    assert_eq!(
        boundary.publish_history_row(10, [99; 32], &mut counts),
        Some((Some([0; 32]), None))
    );
    assert!(matches!(boundary, BTree{entries,..} if entries[&10]==[99;32]));
    assert_eq!(counts, [10, 10, 10]);
    for (n, has_root, height, mut leaves) in [
        (1, false, 0, vec![]),
        (12, true, 0, vec![]),
        (11, true, 1, vec![4, 6]),
        (10, true, 0, vec![10]),
        (12, true, 2, vec![5, 6]),
    ] {
        let mut tree = BTree {
            has_root,
            height,
            entries: (0..n).map(|i| (i, [0; 32])).collect(),
        };
        let before = (tree.clone(), leaves.clone());
        assert_eq!(tree.publish_history_row(0, [255; 32], &mut leaves), None);
        assert_eq!((tree, leaves), before);
    }
    println!("demotions={cases} invalid_unchanged=5");
}
