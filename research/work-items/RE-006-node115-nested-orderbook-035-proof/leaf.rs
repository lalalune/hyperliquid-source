//! Packet-only normal-return model for an empty handle or a single root leaf.
use node115_sorted_set_read::{LayoutError, Node, contains};

#[derive(Debug, PartialEq)]
enum Stop {
    Invalid(LayoutError),
    NeedsSplit,
}

// The returned bool is the old membership bit. Vec length models both
// counts only in the single-leaf case. No native layout is assumed.
fn probe_and_insert(keys: &mut Vec<u64>, key: u64) -> Result<bool, Stop> {
    let edges = [None; 12];
    let root = Node::new(keys, &edges[..=keys.len().min(11)]).map_err(Stop::Invalid)?;
    if contains((!keys.is_empty()).then_some(&root), key) {
        return Ok(true);
    }
    if keys.len() == 11 {
        return Err(Stop::NeedsSplit);
    }
    let pos = keys.partition_point(|&v| v < key);
    keys.insert(pos, key);
    Ok(false)
}

#[test]
fn every_gap_and_hit() {
    for n in 0..=11 {
        let original: Vec<u64> = (0..n).map(|i| 2 * i + 1).collect();
        for &hit in &original {
            let mut leaf = original.clone();
            assert_eq!(probe_and_insert(&mut leaf, hit), Ok(true));
            assert_eq!(leaf, original);
        }
        for pos in 0..=original.len() {
            let mut leaf = original.clone();
            let key = if pos == original.len() {
                u64::MAX
            } else {
                2 * pos as u64
            };
            let result = probe_and_insert(&mut leaf, key);
            if n == 11 {
                assert_eq!(result, Err(Stop::NeedsSplit));
                assert_eq!(leaf, original);
                continue;
            }
            assert_eq!(result, Ok(false));
            assert_eq!(leaf.len(), original.len() + 1);
            assert_eq!(leaf[pos], key);
            assert_eq!(leaf[..pos], original[..pos]);
            assert_eq!(leaf[pos + 1..], original[pos..]);
            assert_eq!(probe_and_insert(&mut leaf, key), Ok(true));
            assert_eq!(leaf.len(), original.len() + 1);
        }
    }
}

#[test]
fn invalid_input_is_an_adapter_error() {
    for mut leaf in [vec![2, 1], vec![1, 1], (0..12).collect()] {
        let before = leaf.clone();
        assert!(matches!(
            probe_and_insert(&mut leaf, 3),
            Err(Stop::Invalid(_))
        ));
        assert_eq!(leaf, before);
    }
}
