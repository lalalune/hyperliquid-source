#![forbid(unsafe_code)]
#[path = "../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
use margin_tiers::{TierRow, TierStorage};
use std::collections::{btree_map, vec_deque};
use std::ops::{Bound, Bound::*, RangeBounds};

pub enum TierRange<'a> {
    Empty,
    Flat(vec_deque::Iter<'a, (u64, TierRow)>),
    Tree(btree_map::Range<'a, u64, TierRow>),
}

// The two guard forms give different register allocations in this build.
pub fn recovered_range<'a>(
    rows: &'a TierStorage,
    bounds: (Bound<u64>, Bound<u64>),
) -> TierRange<'a> {
    let (lo, hi) = (bounds.start_bound(), bounds.end_bound());
    #[cfg(compact)]
    match (lo, hi) {
        (Excluded(i), Excluded(j)) => {
            if i >= j {
                return TierRange::Empty;
            }
        }
        (Unbounded, _) | (_, Unbounded) => (),
        (Included(i) | Excluded(i), Included(j) | Excluded(j)) => {
            if i > j {
                return TierRange::Empty;
            }
        }
    }
    #[cfg(not(compact))]
    match (lo, hi) {
        (Excluded(i), Excluded(j)) => {
            if i >= j {
                return TierRange::Empty;
            }
        }
        (Excluded(i), Included(j)) => {
            if i > j {
                return TierRange::Empty;
            }
        }
        _ => {
            if let (Included(i) | Excluded(i), Included(j)) | (Included(i), Excluded(j)) = (lo, hi)
            {
                if i > j {
                    return TierRange::Empty;
                }
            }
        }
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
            (start <= end)
                .then(|| d.range(start..end))
                .map(TierRange::Flat)
                .unwrap_or(TierRange::Empty)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::num::NonZeroU8;

    fn row(k: u64) -> (u64, TierRow) {
        (
            k,
            TierRow {
                prefix: [0, 1],
                deduction: k,
                leverage: NonZeroU8::MIN,
            },
        )
    }

    #[test]
    fn every_wrap_and_endpoint() {
        let keys = [0, 1, 4, 8, 16, 31, 32, u64::MAX];
        let mut bounds = vec![Unbounded];
        for v in keys.into_iter().chain([2, 33]) {
            bounds.extend([Included(v), Excluded(v)]);
        }
        let mut stores = vec![
            TierStorage::Tree(keys.map(row).into()),
            TierStorage::Flat(VecDeque::new()),
            TierStorage::Tree(Default::default()),
            TierStorage::Tree((0..513).map(row).collect()),
        ];
        for split in 0..keys.len() {
            let mut q = VecDeque::with_capacity(keys.len());
            q.extend((0..split).map(|_| row(0)));
            for k in keys {
                if q.len() == keys.len() {
                    q.pop_front();
                }
                q.push_back(row(k));
            }
            assert_eq!(q.as_slices().1.len(), split);
            stores.push(TierStorage::Flat(q));
        }
        for rows in &stores {
            let all: Vec<_> = match rows {
                TierStorage::Flat(q) => q.iter().map(|(k, v)| (*k, v)).collect(),
                TierStorage::Tree(t) => t.iter().map(|(k, v)| (*k, v)).collect(),
            };
            for &lo in &bounds {
                for &hi in &bounds {
                    let expected: Vec<_> = all
                        .iter()
                        .rev()
                        .filter(|(k, _)| (lo, hi).contains(k))
                        .map(|(k, v)| (*k, std::ptr::from_ref(*v)))
                        .collect();
                    let out = recovered_range(rows, (lo, hi));
                    let rejected = match (lo, hi) {
                        (Unbounded, _) | (_, Unbounded) => false,
                        (Included(a) | Excluded(a), Included(b) | Excluded(b)) => {
                            a > b || (a == b && lo == Excluded(a) && hi == Excluded(b))
                        }
                    };
                    assert_eq!(matches!(out, TierRange::Empty), rejected);
                    let got: Vec<_> = match out {
                        TierRange::Empty => vec![],
                        TierRange::Flat(r) => {
                            r.rev().map(|(k, v)| (*k, std::ptr::from_ref(v))).collect()
                        }
                        TierRange::Tree(r) => {
                            r.rev().map(|(k, v)| (*k, std::ptr::from_ref(v))).collect()
                        }
                    };
                    assert_eq!(got, expected);
                }
            }
        }
    }
}
