#![forbid(unsafe_code)]
#[path = "../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
use margin_tiers::{TierStorage, TierRow};
use std::collections::{btree_map, vec_deque};
use std::ops::{Bound::*, Bound, RangeBounds};
pub enum TierRange<'a> {
    Empty,
    Flat(vec_deque::Iter<'a, (u64, TierRow)>),
    Tree(btree_map::Range<'a, u64, TierRow>),
}
pub fn recovered_range<'a>(rows: &'a TierStorage, bounds: (Bound<u64>, Bound<u64>)) -> TierRange<'a> {
    match (bounds.start_bound(), bounds.end_bound()) {
        (Excluded(i), Excluded(j)) => if i >= j { return TierRange::Empty; },
        (Unbounded, _) | (_, Unbounded) => (),
        (Included(i) | Excluded(i), Included(j) | Excluded(j)) => if i > j { return TierRange::Empty; },
    }
    match rows {
        TierStorage::Tree(t) => TierRange::Tree(t.range(bounds)),
        TierStorage::Flat(d) => {
            let start = match bounds.start_bound() {
                Included(i) => d.partition_point(|(k, _)| k < i),
                Excluded(i) => d.partition_point(|(k, _)| k <= i),
                Unbounded => 0,
            };
            let end = match bounds.end_bound() {
                Included(i) => d.partition_point(|(k, _)| k <= i),
                Excluded(i) => d.partition_point(|(k, _)| k < i),
                Unbounded => d.len(),
            };
            if start > end { TierRange::Empty } else { TierRange::Flat(d.range(start..end)) }
        }
    }
}

#[cfg(test)]
mod range_tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::num::NonZeroU8;

    fn row(k: u64) -> (u64, TierRow) {
        (k, TierRow { prefix: [k, !k], deduction: k, leverage: NonZeroU8::MIN })
    }
    fn consume(r: TierRange<'_>, reverse: bool) -> Vec<u64> {
        match r {
            TierRange::Empty => Vec::new(),
            TierRange::Flat(i) => if reverse { i.rev().map(|x| x.0).collect() } else { i.map(|x| x.0).collect() },
            TierRange::Tree(i) => if reverse { i.rev().map(|x| *x.0).collect() } else { i.map(|x| *x.0).collect() },
        }
    }
    fn selected(k: u64, lower: Bound<u64>, upper: Bound<u64>) -> bool {
        let lo = match lower { Unbounded => true, Included(v) => k >= v, Excluded(v) => k > v };
        let hi = match upper { Unbounded => true, Included(v) => k <= v, Excluded(v) => k < v };
        lo && hi
    }
    #[test]
    fn all_bound_kinds_endpoints_and_wrapped_storage() {
        let empty = VecDeque::new();
        let small: VecDeque<_> = [0, 1, 31, 63, u64::MAX].into_iter().map(row).collect();
        let mut wrapped: VecDeque<_> = (0..64).map(row).collect();
        wrapped.drain(..32);
        wrapped.extend((64..96).map(row));
        assert!(!wrapped.as_slices().1.is_empty());
        let storages = [TierStorage::Flat(empty), TierStorage::Flat(small), TierStorage::Flat(wrapped),
            TierStorage::Tree(BTreeMap::new()), TierStorage::Tree([0, 1, 31, 63, u64::MAX].into_iter().map(row).collect()),
            TierStorage::Tree((0..512).map(row).collect())];
        let mut bounds=vec![Unbounded];
        for k in [0,1,2,31,63,64,u64::MAX] { bounds.extend([Included(k),Excluded(k)]); }
        let mut count=0;
        for storage in &storages {
            let keys: Vec<_> = match storage { TierStorage::Flat(d) => d.iter().map(|x| x.0).collect(), TierStorage::Tree(t) => t.keys().copied().collect() };
            for &lower in &bounds { for &upper in &bounds {
                let mut expected: Vec<_> = keys.iter().copied().filter(|&k|selected(k,lower,upper)).collect();
                assert_eq!(consume(recovered_range(storage,(lower,upper)),false), expected);
                expected.reverse();
                assert_eq!(consume(recovered_range(storage,(lower,upper)),true), expected);
                count+=1;
            }}
        }
        assert_eq!(count,1350);
    }
    #[test]
    fn invalid_bounds_empty_tag_precedes_storage() {
        for storage in [TierStorage::Flat([row(0)].into()),TierStorage::Tree([row(0)].into())] {
            for b in [(Excluded(0),Excluded(0)),(Included(u64::MAX),Included(0)),(Excluded(1),Included(0))] {
                assert!(matches!(recovered_range(&storage,b),TierRange::Empty));
            }
            assert!(!matches!(recovered_range(&storage,(Included(0),Excluded(0))),TierRange::Empty));
        }
    }
    #[test]
    fn selected_rows_retain_borrowed_identity() {
        for storage in [TierStorage::Flat((0..512).map(row).collect()),TierStorage::Tree((0..512).map(row).collect())] {
            let expected = match &storage { TierStorage::Flat(d)=> &d[255].1, TierStorage::Tree(t)=> &t[&255] };
            let actual=match recovered_range(&storage,(Unbounded,Included(255))) {
                TierRange::Flat(mut i)=> &i.next_back().unwrap().1,
                TierRange::Tree(mut i)=> i.next_back().unwrap().1,
                TierRange::Empty=>panic!("nonempty interval"),
            };
            assert!(std::ptr::eq(expected,actual));
        }
    }
}
