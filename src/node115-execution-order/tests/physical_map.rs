use node115_execution_order::physical_map::{
    map_ring_entries, map_tree_entries, MapProjectionError,
};
use node115_execution_order::{compare_64, Entry, Row64};
use std::cmp::Ordering;
use std::collections::BTreeMap;

fn key(n: u64) -> [u8; 20] {
    let mut k = [0; 20];
    k[..8].copy_from_slice(&n.to_be_bytes());
    k[19] = 255;
    k
}
fn entry(n: u64) -> Entry {
    Entry {
        key: key(n),
        value: u64::MAX - n,
    }
}
fn row(e: Entry) -> [u8; 32] {
    let mut r = [0xa5; 32];
    r[..20].copy_from_slice(&e.key);
    r[24..].copy_from_slice(&e.value.to_le_bytes());
    r
}
#[test]
fn every_small_wrap_is_forward_and_preserves_duplicates() {
    for capacity in 1..=12 {
        let rows: Vec<_> = (0..capacity).map(|n| row(entry(n as u64))).collect();
        for head in 0..2 * capacity {
            for length in 0..=capacity {
                let expected: Vec<_> = (0..length)
                    .map(|n| entry(((head + n) % capacity) as u64))
                    .collect();
                assert_eq!(map_ring_entries(&rows, head, length).unwrap(), expected);
            }
        }
    }
    let rows = [row(entry(7)), row(entry(7))];
    assert_eq!(
        map_ring_entries(&rows, 1, 2).unwrap(),
        vec![entry(7), entry(7)]
    );
    assert_eq!(map_ring_entries(&[], usize::MAX, 0), Ok(vec![]));
    assert_eq!(map_ring_entries(&rows, usize::MAX, 0), Ok(vec![]));
    assert_eq!(
        map_ring_entries(&rows, 4, 1),
        Err(MapProjectionError::InvalidRing)
    );
    assert_eq!(
        map_ring_entries(&rows, 0, 3),
        Err(MapProjectionError::InvalidRing)
    );
    assert_eq!(
        map_ring_entries(&[], 0, 1),
        Err(MapProjectionError::InvalidRing)
    );
}
fn word(b: &mut [u8], at: usize, value: u64) {
    b[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
fn build(
    nodes: &mut BTreeMap<u64, Vec<u8>>,
    height: usize,
    width: usize,
    parent: u64,
    edge: usize,
    next_id: &mut u64,
    expected: &mut Vec<Entry>,
) -> u64 {
    let id = *next_id;
    *next_id += 1;
    let mut b = vec![0; if height == 0 { 0x140 } else { 0x1a0 }];
    word(&mut b, 0, parent);
    b[0x13c..0x13e].copy_from_slice(&(edge as u16).to_le_bytes());
    b[0x13e..0x140].copy_from_slice(&(width as u16).to_le_bytes());
    for slot in 0..=width {
        if height > 0 {
            let child = build(nodes, height - 1, width, id, slot, next_id, expected);
            word(&mut b, 0x140 + slot * 8, child);
        }
        if slot < width {
            let e = entry(expected.len() as u64);
            b[0x60 + 20 * slot..0x60 + 20 * (slot + 1)].copy_from_slice(&e.key);
            word(&mut b, 8 + slot * 8, e.value);
            expected.push(e);
        }
    }
    nodes.insert(id, b);
    id
}
fn project(
    nodes: &BTreeMap<u64, Vec<u8>>,
    height: usize,
    count: usize,
) -> Result<Vec<Entry>, MapProjectionError> {
    let refs = nodes.iter().map(|(a, b)| (*a, b.as_slice())).collect();
    map_tree_entries(&refs, 1, height, count)
}
#[test]
fn tree_separators_and_ring_agree_in_existing_comparator() {
    for height in 0..=3 {
        for width in 1..=3 {
            let mut nodes = BTreeMap::new();
            let mut expected = vec![];
            build(&mut nodes, height, width, 0, 0, &mut 1, &mut expected);
            let actual = project(&nodes, height, expected.len()).unwrap();
            assert_eq!(actual, expected);
            let mut ring: Vec<_> = expected.iter().copied().map(row).collect();
            ring.rotate_right(1);
            let flat = map_ring_entries(&ring, 1, ring.len()).unwrap();
            assert_eq!(actual, flat);
            let left = Row64 {
                word: u64::MAX,
                map: &actual,
                keys: &[],
            };
            let right = Row64 {
                word: u64::MAX,
                map: &flat,
                keys: &[],
            };
            assert_eq!(compare_64(left, right), Ordering::Equal);
            let mut changed = flat.clone();
            changed[0].value = 0;
            assert_eq!(
                compare_64(
                    left,
                    Row64 {
                        map: &changed,
                        ..right
                    }
                ),
                Ordering::Greater
            );
            for byte in 0..20 {
                let mut changed = flat.clone();
                changed[0].key[byte] ^= 128;
                assert_ne!(
                    compare_64(
                        left,
                        Row64 {
                            map: &changed,
                            ..right
                        }
                    ),
                    Ordering::Equal
                );
            }
        }
    }
}
#[test]
fn impossible_height_is_rejected_before_reading_any_nodes() {
    // Enough distinct addresses for the old height check, but no room for
    // the four nonempty leaves of a tree of height two.
    let nodes = BTreeMap::from([(2, vec![]), (3, vec![]), (4, vec![])]);
    assert_eq!(project(&nodes, 2, 3), Err(MapProjectionError::InvalidNode));
}

#[test]
fn malformed_tree_and_count_controls() {
    let mut nodes = BTreeMap::new();
    let mut expected = vec![];
    build(&mut nodes, 1, 1, 0, 0, &mut 1, &mut expected);
    assert!(project(&nodes, 1, 2).is_err());
    assert!(project(&nodes, 1, 4).is_err());
    for (id, offset, value) in [
        (1, 0, 7),
        (2, 0, 9),
        (2, 0x13c, 1),
        (1, 0x140, 1),
        (1, 0x148, 2),
        (1, 0x13e, 12),
        (1, 0x13e, 0),
    ] {
        let mut bad = nodes.clone();
        bad.get_mut(&id).unwrap()[offset] = value;
        assert!(project(&bad, 1, 3).is_err(), "id {id}, offset {offset}");
    }
    let mut missing = nodes.clone();
    missing.remove(&2);
    assert_eq!(
        project(&missing, 1, 3),
        Err(MapProjectionError::MissingNode(2))
    );
    for len in [0, 8, 0x60, 0x13f] {
        let mut bad = nodes.clone();
        bad.get_mut(&2).unwrap().truncate(len);
        assert!(project(&bad, 1, 3).is_err());
    }
    assert_eq!(
        map_tree_entries(&BTreeMap::new(), 0, usize::MAX, 0),
        Ok(vec![])
    );
}
#[test]
fn maximum_node_width_and_ignored_padding() {
    let mut nodes = BTreeMap::new();
    let mut expected = vec![];
    build(&mut nodes, 0, 11, 0, 0, &mut 1, &mut expected);
    assert_eq!(project(&nodes, 0, 11).unwrap(), expected);
    let mut r = row(entry(9));
    let before = map_ring_entries(&[r], 0, 1).unwrap();
    r[20..24].fill(0x3c);
    assert_eq!(map_ring_entries(&[r], 0, 1).unwrap(), before);
}

#[test]
fn synthetic_order_control_does_not_sort_or_deduplicate() {
    let mut nodes = BTreeMap::new();
    build(&mut nodes, 1, 1, 0, 0, &mut 1, &mut vec![]);
    for (id, n) in [(2, 9), (1, 0), (3, 0)] {
        let b = nodes.get_mut(&id).unwrap();
        b[0x60..0x74].copy_from_slice(&key(n));
        word(b, 8, u64::MAX - n);
    }
    // Deliberately unsorted fixture is a traversal control, not a valid
    // application BTree invariant or an insertion-behavior claim.
    assert_eq!(
        project(&nodes, 1, 3).unwrap(),
        vec![entry(9), entry(0), entry(0)]
    );
}
