use node115_execution_order::{compare_keys, nested_history::*, Key};
use std::collections::BTreeMap;
fn node(parent: u64, edge: u16, keys: &[Key], children: &[u64]) -> Vec<u8> {
    let mut out = vec![0; 0xe8 + 8 * children.len()];
    out[..8].copy_from_slice(&parent.to_le_bytes());
    out[0xe4..0xe6].copy_from_slice(&edge.to_le_bytes());
    out[0xe6..0xe8].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (i, k) in keys.iter().enumerate() {
        out[8 + 20 * i..28 + 20 * i].copy_from_slice(k);
    }
    for (i, c) in children.iter().enumerate() {
        out[0xe8 + 8 * i..0xf0 + 8 * i].copy_from_slice(&c.to_le_bytes());
    }
    out
}
fn key(n: u8) -> Key {
    let mut k = [0x80; 20];
    k[19] = n;
    k
}
#[test]
fn projects_twenty_keys_including_an_internal_separator() {
    let all: Vec<_> = (0..20).map(key).collect();
    let root = node(0, 0, &all[9..10], &[2, 3]);
    let a = node(1, 0, &all[..9], &[]);
    let b = node(1, 1, &all[10..], &[]);
    let nodes = BTreeMap::from([(1, root.as_slice()), (2, a.as_slice()), (3, b.as_slice())]);
    let result = nested_history_keys(&nodes, 1, 1, 20).unwrap();
    assert_eq!(result, all);
    assert!(compare_keys(&result, &all[..19]).is_gt());
    assert_eq!(
        nested_history_keys(&nodes, 1, 1, 19),
        Err(KeyProjectionError::CountMismatch)
    );
    assert_eq!(
        nested_history_keys(&nodes, 1, 1, 21),
        Err(KeyProjectionError::CountMismatch)
    );
}
#[test]
fn short_sort_keeps_distinct_twentieth_bytes_and_compacts_exact_duplicates() {
    let bytes = node(0, 0, &[key(200), key(1), key(1), key(190)], &[]);
    let map = BTreeMap::from([(1, bytes.as_slice())]);
    assert_eq!(
        nested_history_keys(&map, 1, 0, 4).unwrap(),
        [key(1), key(190), key(200)]
    );
    assert!(nested_history_keys(&BTreeMap::new(), 0, 0, 0)
        .unwrap()
        .is_empty());
}

#[test]
fn nested_projection_requires_a_parentless_root() {
    let child = node(9, 2, &[key(1)], &[]);
    let root = node(0, u16::MAX, &[key(1)], &[]);
    let nodes = BTreeMap::from([(1, child.as_slice()), (2, root.as_slice())]);
    assert_eq!(
        nested_history_keys(&nodes, 1, 0, 1),
        Err(KeyProjectionError::InvalidNode)
    );
    assert_eq!(nested_history_keys(&nodes, 2, 0, 1).unwrap(), [key(1)]);
}

// Spread keys across equal-depth subtrees, including each internal separator.
fn tree(image: &mut Vec<Vec<u8>>, parent: u64, edge: u16, keys: &[Key], fanouts: &[usize]) -> u64 {
    let id = image.len() as u64 + 1;
    image.push(Vec::new());
    if let Some((&width, rest)) = fanouts.split_first() {
        let mut separators = Vec::new();
        let mut children = Vec::new();
        let mut tail = keys;
        for i in 0..width {
            let n = (tail.len() + 1) / (width - i) - 1;
            children.push(tree(image, id, i as u16, &tail[..n], rest));
            tail = &tail[n..];
            if let Some((first, remaining)) = tail.split_first() {
                separators.push(*first);
                tail = remaining;
            }
        }
        image[id as usize - 1] = node(parent, edge, &separators, &children);
    } else {
        image[id as usize - 1] = node(parent, edge, keys, &[]);
    }
    id
}

#[test]
fn long_history_projects_across_sort_boundaries() {
    for n in [21, 64, 65, 204, 205] {
        let fanouts: &[usize] = match n {
            21 => &[3],
            64 | 65 => &[7],
            _ => &[3, 7],
        };
        let expected: Vec<_> = (0..n).map(key).collect();
        let mut irregular = expected.clone();
        irregular.reverse();
        irregular[0] = key(0);
        for (keys, want) in [
            (&expected, &expected[..]),
            (&irregular, &expected[..expected.len() - 1]),
        ] {
            let mut image = Vec::new();
            let root = tree(&mut image, 0, 0, keys, fanouts);
            let nodes = image
                .iter()
                .enumerate()
                .map(|(i, bytes)| (i as u64 + 1, bytes.as_slice()))
                .collect();
            let actual = nested_history_keys(&nodes, root, fanouts.len(), keys.len()).unwrap();
            assert_eq!(actual, want);
            assert!(compare_keys(&actual, want).is_eq());
        }
    }
}

#[test]
fn invalid_long_descriptors_are_bounded_before_walk() {
    let bytes = node(0, 0, &[key(1)], &[]);
    let nodes = BTreeMap::from([
        (1, bytes.as_slice()),
        (2, bytes.as_slice()),
        (3, bytes.as_slice()),
    ]);
    assert_eq!(
        nested_history_keys(&nodes, 1, 2, 21),
        Err(KeyProjectionError::InvalidNode)
    );
    assert_eq!(
        nested_history_keys(&nodes, 1, 0, usize::MAX),
        Err(KeyProjectionError::CountMismatch)
    );
}
