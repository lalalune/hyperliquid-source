use node115_execution_history_selection::tree::{select_tree, History, TreeError};
use std::collections::BTreeMap;
fn build(kind: History) -> BTreeMap<u64, Vec<u8>> {
    let width = match kind {
        History::First => 24,
        History::Second => 72,
    };
    // Two levels of internal separators. A zero second-history word on a separator
    // must skip that row while still visiting the subtree to its left.
    let mut out = BTreeMap::new();
    for (address, parent, edge, key, children) in [
        (11_u64, 0_u64, 0_u16, 40_u64, Some([21_u64, 22_u64])),
        (21, 11, 0, 20, Some([31, 32])),
        (22, 11, 1, 60, Some([33, 34])),
        (31, 21, 0, 10, None),
        (32, 21, 1, 30, None),
        (33, 22, 0, 50, None),
        (34, 22, 1, 70, None),
    ] {
        let parent_edge = 0x60 + 11 * width;
        let mut data = vec![0; parent_edge + 8 + if children.is_some() { 16 } else { 0 }];
        data[0..8].copy_from_slice(&parent.to_le_bytes());
        data[8..16].copy_from_slice(&key.to_le_bytes());
        data[parent_edge..parent_edge + 2].copy_from_slice(&edge.to_le_bytes());
        data[parent_edge + 2..parent_edge + 4].copy_from_slice(&1u16.to_le_bytes());
        data[0x60] = key as u8;
        if width == 72 && key != 40 {
            data[0x60 + 0x28] = 1;
        }
        if let Some(c) = children {
            for (j, v) in c.into_iter().enumerate() {
                let i = parent_edge + 8 + 8 * j;
                data[i..i + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        out.insert(address, data);
    }
    out
}
#[test]
fn two_level_trees_match_independent_ordered_rows() {
    for kind in [History::First, History::Second] {
        let storage = build(kind);
        let nodes = storage.iter().map(|(&a, d)| (a, d.as_slice())).collect();
        for remaining in 0..=7 {
            for cutoff in [
                None,
                Some(0),
                Some(20),
                Some(40),
                Some(55),
                Some(70),
                Some(u64::MAX),
            ] {
                let actual = select_tree(kind, &nodes, 11, 2, remaining, cutoff).unwrap();
                let expected: Vec<u64> = [70, 60, 50, 40, 30, 20, 10]
                    .into_iter()
                    .take(remaining)
                    .take_while(|&k| cutoff.is_none_or(|limit| k > limit))
                    .filter(|&k| matches!(kind, History::First) || k != 40)
                    .collect();
                assert_eq!(actual.iter().map(|r| r.key).collect::<Vec<_>>(), expected);
                assert!(actual.iter().all(|r| r.value[0] == r.key as u8));
            }
        }
        assert_eq!(
            select_tree(kind, &nodes, 11, 2, 8, None),
            Err(TreeError::InconsistentLength)
        );
    }
}
#[test]
fn empty_iterator_and_invalid_paths() {
    assert!(
        select_tree(History::Second, &BTreeMap::new(), 0, 99, 0, None)
            .unwrap()
            .is_empty()
    );
    let mut storage = build(History::First);
    storage.get_mut(&34).unwrap()[0] = 99;
    let nodes = storage.iter().map(|(&a, d)| (a, d.as_slice())).collect();
    assert_eq!(
        select_tree(History::First, &nodes, 11, 2, 7, None),
        Err(TreeError::InvalidImage)
    );
}

#[test]
fn declared_root_cannot_be_a_child_of_another_node() {
    for kind in [History::First, History::Second] {
        let storage = build(kind);
        let nodes = storage.iter().map(|(&a, d)| (a, d.as_slice())).collect();
        assert_eq!(
            select_tree(kind, &nodes, 22, 1, 3, None),
            Err(TreeError::InvalidImage)
        );
    }
}
