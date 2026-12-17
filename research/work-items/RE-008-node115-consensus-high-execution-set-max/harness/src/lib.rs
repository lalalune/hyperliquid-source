#![forbid(unsafe_code)]
//! Execution-state maximum over 32-byte rows. The auxiliary set and map
//! instantiations adapt the MIT RE-002 sysroot residual harness rsc_b_h5
//! to reproduce the iterator comparison across two codegen units.
use core::hint::black_box;
use std::collections::{btree_map, btree_set, BTreeMap, BTreeSet};
#[inline(never)]
pub fn eq_map<K: Ord + 'static, V: Ord + 'static>() {
    black_box(
        <btree_map::Iter<'static, K, V> as Iterator>::eq::<btree_map::Iter<'static, K, V>>
            as fn(btree_map::Iter<'static, K, V>, btree_map::Iter<'static, K, V>) -> bool,
    );
    black_box(<BTreeMap<K, V> as PartialEq>::eq as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> bool);
    black_box(
        <BTreeMap<K, V> as Ord>::cmp as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> core::cmp::Ordering,
    );
    black_box(
        <BTreeMap<K, V> as PartialOrd>::partial_cmp
            as fn(&BTreeMap<K, V>, &BTreeMap<K, V>) -> Option<core::cmp::Ordering>,
    );
}
#[inline(never)]
pub fn eq_set<K: Ord + 'static>() {
    black_box(
        <btree_set::Iter<'static, K> as Iterator>::eq::<btree_set::Iter<'static, K>>
            as fn(btree_set::Iter<'static, K>, btree_set::Iter<'static, K>) -> bool,
    );
    black_box(<BTreeSet<K> as PartialEq>::eq as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(<BTreeSet<K> as Ord>::cmp as fn(&BTreeSet<K>, &BTreeSet<K>) -> core::cmp::Ordering);
    black_box(BTreeSet::<K>::is_subset as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(BTreeSet::<K>::is_disjoint as fn(&BTreeSet<K>, &BTreeSet<K>) -> bool);
    black_box(
        <btree_set::Union<'static, K> as Iterator>::next
            as fn(&mut btree_set::Union<'static, K>) -> Option<&'static K>,
    );
    black_box(
        <btree_set::Intersection<'static, K> as Iterator>::next
            as fn(&mut btree_set::Intersection<'static, K>) -> Option<&'static K>,
    );
    black_box(
        <btree_set::Difference<'static, K> as Iterator>::next
            as fn(&mut btree_set::Difference<'static, K>) -> Option<&'static K>,
    );
    black_box(
        <btree_set::SymmetricDifference<'static, K> as Iterator>::next
            as fn(&mut btree_set::SymmetricDifference<'static, K>) -> Option<&'static K>,
    );
}
#[inline(never)]
pub fn instantiate_collections() {
    eq_map::<u64, [u8; 20]>();
    eq_map::<[u8; 20], u64>();
    eq_set::<[u8; 20]>();
}
use std::cmp::Ordering;
pub type Set = BTreeSet<[u8; 20]>;
pub type Row = (u64, Set);
#[inline(never)]
pub fn compare_rows(_: &mut (), a: &&Row, b: &&Row) -> Ordering {
    a.cmp(b)
}
pub fn best(rows: &[Row]) -> Option<&Row> {
    rows.iter().max_by(|a, b| compare_rows(&mut (), a, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(last: u8) -> [u8; 20] {
        let mut bytes = [0; 20];
        bytes[19] = last;
        bytes
    }

    #[test]
    fn unsigned_word_before_set() {
        assert_eq!(std::mem::size_of::<Row>(), 32);
        assert!(best(&[]).is_none());
        let rows = [(u64::MAX, Set::new()), (0, Set::from([key(255)]))];
        assert!(std::ptr::eq(best(&rows).unwrap(), &rows[0]));
    }

    #[test]
    fn equal_word_uses_full_sorted_keys_then_prefix_length() {
        let rows = [
            (7, Set::from([key(1), key(255)])),
            (7, Set::from([key(2)])),
            (7, Set::from([key(3), key(2)])),
        ];
        assert_eq!(best(&rows[..2]), Some(&rows[1]));
        assert_eq!(best(&rows), Some(&rows[2]));
    }

    #[test]
    fn equal_multi_node_sets_choose_last() {
        let rows = [
            (1, (0..100).map(key).collect()),
            (1, (0..100).rev().map(key).collect()),
        ];
        assert_eq!(compare_rows(&mut (), &&rows[0], &&rows[1]), Ordering::Equal);
        assert!(std::ptr::eq(best(&rows).unwrap(), &rows[1]));
    }
}
