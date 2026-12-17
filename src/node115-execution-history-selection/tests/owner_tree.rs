use node115_execution_history_selection::tree::{owner_tree_candidates, TreeError};
use std::collections::BTreeMap;

fn node(parent: u64, slot: u16, values: &[u8], edges: &[u64]) -> Vec<u8> {
    let mut bytes = vec![0xcc; 0x4b0 + edges.len() * 8];
    bytes[..8].copy_from_slice(&parent.to_le_bytes());
    bytes[0x4ac..0x4ae].copy_from_slice(&slot.to_le_bytes());
    bytes[0x4ae..0x4b0].copy_from_slice(&(values.len() as u16).to_le_bytes());
    for (i, &value) in values.iter().enumerate() {
        let offset = 0x44 + 88 * i;
        bytes[offset..offset + 20].fill(value);
        bytes[offset + 19] = !value;
        bytes[0x3d0 + i * 20..0x3e4 + i * 20].fill(i as u8);
    }
    for (i, child) in edges.iter().enumerate() {
        bytes[1200 + 8 * i..1208 + 8 * i].copy_from_slice(&child.to_le_bytes());
    }
    bytes
}

fn key(n: u8) -> [u8; 20] {
    let mut out = [n; 20];
    out[19] = !n;
    out
}

#[test]
fn forward_separator_and_duplicate_values_before_sort() {
    let root = node(0, 0, &[17], &[2, 3]);
    let left = node(1, 0, &[9, 4, 3, 2, 1], &[]);
    let right = node(1, 1, &[9, 7, 7, 8, 6], &[]);
    let nodes = BTreeMap::from([(1, &root[..]), (2, &left[..]), (3, &right[..])]);
    let expected = [9, 4, 3, 2, 1, 17, 9, 7, 7, 8, 6].map(key);
    for n in 0..=11 {
        assert_eq!(
            owner_tree_candidates(&nodes, 1, 1, n).unwrap(),
            expected[..n]
        );
    }
    assert_eq!(
        owner_tree_candidates(&nodes, 1, 1, 12),
        Err(TreeError::InconsistentLength)
    );
}

#[test]
fn null_root_and_corrupt_links() {
    let root = node(0, 0, &[1], &[2, 3]);
    let left = node(1, 1, &[2], &[]);
    let nodes = BTreeMap::from([(1, &root[..]), (2, &left[..])]);
    assert!(owner_tree_candidates(&nodes, 0, usize::MAX, 99)
        .unwrap()
        .is_empty());
    assert_eq!(
        owner_tree_candidates(&nodes, 1, 1, 1),
        Err(TreeError::InvalidImage)
    );
    let leaf = node(0, 0, &[5; 11], &[]);
    let nodes = BTreeMap::from([(1, &leaf[..])]);
    assert_eq!(
        owner_tree_candidates(&nodes, 1, 0, 11).unwrap(),
        [key(5); 11]
    );
}
