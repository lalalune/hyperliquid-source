use super::*;

#[path = "../tests/fixtures.rs"]
mod fixtures;
use fixtures::*;

#[test]
fn empty_maps() {
    both(&[], 0, None);
}

#[test]
fn first_miss_before_between_and_after() {
    for k in [0, 2, 4] {
        both(&[(1, 2), (3, 4)], k, None);
    }
}

#[test]
fn second_miss_returns_first_address() {
    both(&[(3, 8), (9, 1)], 3, Some(8));
}

#[test]
fn stops_after_two_lookups() {
    both(&[(1, 2), (2, 3), (3, 4)], 1, Some(3));
}

#[test]
fn self_link() {
    both(&[(7, 7)], 7, Some(7));
}

#[test]
fn two_entry_cycle() {
    both(&[(1, 2), (2, 1)], 2, Some(2));
}

#[test]
fn full_width_unsigned_keys() {
    let pairs = [([0; 20], entry([255; 20])), ([255; 20], entry([0; 20]))];
    let ex = exchange(Map::Small(pairs.into()));
    check(&ex, [0; 20], Some([0; 20]));
    check(&ex, [255; 20], Some([255; 20]));
}

#[test]
fn deep_tree_and_last_byte_distinctions() {
    let tree = (0..1024).map(|n| (key(n), entry(key(n + 1)))).collect();
    let ex = exchange(Map::Tree(tree));
    for n in 0..1024 {
        check(&ex, key(n), Some(key((n + 2).min(1024))));
    }
    check(&ex, key(1024), None);
}

#[test]
fn wrapped_deque_crosses_both_directions() {
    let mut rows = Rows::with_capacity(8);
    for n in 0..8 {
        rows.push_back((key(n), entry(key(n + 4))));
    }
    rows.drain(..4);
    for n in 8..12 {
        rows.push_back((key(n), entry(key(n - 4))));
    }
    assert_eq!(rows.as_slices().1.len(), 4);
    let ex = exchange(Map::Small(rows));
    for n in 4..12 {
        check(&ex, key(n), Some(key(n)));
    }
    check(&ex, key(3), None);
}

#[test]
fn deque_and_tree_agree_with_independent_model() {
    let pairs: Vec<_> = (0..85).map(|i| (3 * i, (i * 71 + 13) % 256)).collect();
    let find = |n| pairs.iter().find(|p| p.0 == n).map(|p| p.1);
    for n in 0..256 {
        both(&pairs, n, find(n).map(|v| find(v).unwrap_or(v)));
    }
}
