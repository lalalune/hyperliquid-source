//! Comparison of leverage limits at the union of both tables' lower bounds.
//! Linux x86-64 node #115, 0x38b5600..0x38b5969.
use crate::margin_resolver::Resolved;
use crate::margin_tiers::{Entries, TierRow, TierStorage};
use crate::position_summary::tier;

/// Equal schedules take the first return at 0x38b592d.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LeverageRelation {
    NeverHigher = 0,
    HigherAndNeverLower = 1,
    Crossing = 2,
}

/// One table's rows. Built inside this one-field wrapper, the parent keeps
/// each tree flag in dl or al across the conditional length load and copies
/// it afterwards, as #115 does at 0x38b563b..0x38b5647 and 0x38b575e..0x38b5769.
/// Returning `Entries` directly sets r12b and bl in place instead.
#[derive(Clone)]
struct Rows<'a>(Entries<'a>);

impl<'a> Iterator for Rows<'a> {
    type Item = (&'a u64, &'a TierRow);

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

fn rows(tiers: &TierStorage) -> Rows<'_> {
    Rows(match tiers {
        TierStorage::Flat(deque) => Entries::Flat(deque.iter()),
        TierStorage::Tree(tree) => Entries::Tree(tree.iter()),
    })
}

/// Each table must have increasing, unique lower bounds and cover every
/// visited key of its peer. An uncovered lookup panics at the equivalent
/// of margin_table.rs:145:105. Two empty tables compare as NeverHigher.
pub fn compare_leverage(left: &Resolved<'_>, right: &Resolved<'_>) -> LeverageRelation {
    let limits = rows(left.tiers)
        .map(|(key, row)| (row.leverage.get(), tier(right, *key).leverage.get()))
        .chain(
            rows(right.tiers)
                .map(|(key, row)| (tier(left, *key).leverage.get(), row.leverage.get())),
        );

    // Both passes start at the first key. A greater limit alone cannot
    // distinguish a uniformly higher schedule from one that crosses.
    if limits.clone().all(|(a, b)| a <= b) {
        LeverageRelation::NeverHigher
    } else if limits.clone().all(|(a, b)| a >= b) {
        LeverageRelation::HigherAndNeverLower
    } else {
        LeverageRelation::Crossing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::margin_tiers::{TierRow, TierStorage};
    use std::num::NonZeroU8;
    use LeverageRelation::*;

    fn storages(rows: &[(u64, u8)]) -> [TierStorage; 2] {
        let entry = |&(key, leverage): &(u64, u8)| {
            (
                key,
                TierRow {
                    prefix: [0; 2],
                    deduction: 0,
                    leverage: NonZeroU8::new(leverage).unwrap(),
                },
            )
        };
        [
            TierStorage::Flat(rows.iter().map(entry).collect()),
            TierStorage::Tree(rows.iter().map(entry).collect()),
        ]
    }

    fn relation(left: &TierStorage, right: &TierStorage) -> LeverageRelation {
        let table = |tiers| Resolved {
            name: "",
            tiers,
            metadata: 0,
        };
        compare_leverage(&table(left), &table(right))
    }

    #[test]
    fn union_of_bounds_in_every_storage_pair() {
        for (a, b, expected) in [
            (&[(0, 5)][..], &[(0, 5)][..], NeverHigher),
            (&[(0, 5)], &[(0, 6)], NeverHigher),
            (&[(0, 6)], &[(0, 5)], HigherAndNeverLower),
            // Only the bound held by one side exposes the difference.
            (&[(0, 5)], &[(0, 5), (10, 4)], HigherAndNeverLower),
            (&[(0, 5), (10, 4)], &[(0, 5)], NeverHigher),
            (&[(0, 6), (10, 3)], &[(0, 5), (20, 4)], Crossing),
            (&[(0, 4), (10, 4)], &[(0, 5), (20, 3)], Crossing),
            (&[], &[], NeverHigher),
        ] {
            for left in &storages(a) {
                for right in &storages(b) {
                    assert_eq!(relation(left, right), expected, "{a:?} {b:?}");
                }
            }
        }
    }

    #[test]
    fn uncovered_peer_bound_panics() {
        for left in &storages(&[(0, 5)]) {
            for right in &storages(&[(1, 5)]) {
                assert!(std::panic::catch_unwind(|| relation(left, right)).is_err());
            }
        }
    }
}
