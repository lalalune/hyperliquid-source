use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[test]
fn btree_and_sort_invariants() {
    let mut m: BTreeMap<u64, u64> = BTreeMap::new();
    for i in (0u64..128).rev() {
        m.entry(i).or_insert(i * 3);
    }
    assert_eq!(m.len(), 128);
    assert_eq!(m.get(&42), Some(&126));
    let mut s: BTreeSet<u64> = m.keys().copied().collect();
    assert!(s.remove(&42));
    assert_eq!(s.len(), 127);
    let mut v: Vec<u64> = (0..64).rev().collect();
    v.sort();
    assert_eq!(v[0], 0);
    assert_eq!(v[63], 63);
    let mut dq: VecDeque<u64> = v.into_iter().collect();
    assert_eq!(dq.pop_front(), Some(0));
}
