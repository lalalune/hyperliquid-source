//! `l1/src/clearinghouse/margin_table.rs`: leverage comparison of two margin tables.
use crate::l1_map::L1Map;
use std::num::NonZeroU8;
use std::ops::Bound::{Included, Unbounded};

/// Offsets 16 and 24 are read by the maintenance margin at 0x38b54b0.
/// Nothing compared here reads the prefix.
#[repr(C)]
pub struct Tier {
    pub prefix: [u64; 2],
    pub maintenance_deduction: u64,
    pub max_leverage: NonZeroU8,
}

pub struct MarginTable<'a> {
    pub description: &'a str,
    pub tiers: &'a L1Map<u64, Tier>,
}

/// Discriminants 0, 1, 2 are the returned byte of 0x38b5600.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeverageChange {
    /// The first table never allows more than the second.
    NeverHigher,
    /// The first table allows more somewhere and never less.
    Higher,
    /// Each table allows more than the other somewhere.
    Mixed,
}

impl MarginTable<'_> {
    /// The last tier starting at or below the notional. Panics if there is none.
    #[inline(always)]
    fn tier(&self, notional: u64) -> &Tier {
        self.tiers
            .range((Unbounded, Included(notional)))
            .next_back()
            .unwrap()
            .1
    }

    /// Line 139 of the same source file.
    pub fn first_tier(&self) -> &Tier {
        self.tiers.iter().next().unwrap().1
    }

    /// Compares the leverage of both tables at every tier boundary of either.
    #[inline]
    pub fn compare_leverage(&self, other: &Self) -> LeverageChange {
        let own = self
            .tiers
            .iter()
            .map(|(ntl, tier)| (tier.max_leverage, other.tier(*ntl).max_leverage));
        let others = other
            .tiers
            .iter()
            .map(|(ntl, tier)| (self.tier(*ntl).max_leverage, tier.max_leverage));
        let pairs = own.chain(others);
        if !pairs.clone().any(|(a, b)| a > b) {
            LeverageChange::NeverHigher
        } else if !pairs.clone().any(|(a, b)| a < b) {
            LeverageChange::Higher
        } else {
            LeverageChange::Mixed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Rows<'a> = &'a [(u64, u8)];

    fn map(rows: Rows, tree: bool) -> L1Map<u64, Tier> {
        let rows = rows.iter().map(|&(notional, leverage)| {
            let max_leverage = NonZeroU8::new(leverage).unwrap();
            let tier = Tier {
                prefix: [0; 2],
                maintenance_deduction: 0,
                max_leverage,
            };
            (notional, tier)
        });
        if tree {
            L1Map::Tree(rows.collect())
        } else {
            L1Map::Ring(rows.collect())
        }
    }

    fn compare(a: Rows, b: Rows) -> LeverageChange {
        let mut results = Vec::new();
        for (x, y) in [(false, false), (false, true), (true, false), (true, true)] {
            let (a, b) = (map(a, x), map(b, y));
            let table = |tiers| MarginTable {
                description: "",
                tiers,
            };
            results.push(table(&a).compare_leverage(&table(&b)));
        }
        assert!(results.iter().all(|r| *r == results[0]), "{results:?}");
        results[0]
    }

    #[test]
    fn equal_or_lower_everywhere() {
        assert_eq!(compare(&[(0, 50)], &[(0, 50)]), LeverageChange::NeverHigher);
        assert_eq!(
            compare(&[(0, 50), (100, 20)], &[(0, 50)]),
            LeverageChange::NeverHigher
        );
    }

    #[test]
    fn higher_only_at_a_boundary_of_the_other_table() {
        // At 0 both allow 50. Only the second table changes, at 100.
        assert_eq!(
            compare(&[(0, 50)], &[(0, 50), (100, 20)]),
            LeverageChange::Higher
        );
        assert_eq!(
            compare(&[(0, 50), (101, 20)], &[(0, 50), (100, 20)]),
            LeverageChange::Higher
        );
    }

    #[test]
    fn higher_and_lower() {
        assert_eq!(
            compare(&[(0, 50), (100, 10)], &[(0, 40), (100, 20)]),
            LeverageChange::Mixed
        );
        // Lower at its own boundary, higher at the other table's later one.
        assert_eq!(
            compare(&[(0, 50), (10, 30)], &[(0, 50), (20, 20)]),
            LeverageChange::Mixed
        );
    }

    #[test]
    fn uncovered_boundary_panics_only_when_reached() {
        // The first table has no tier at the second table's boundary 0.
        let early: Rows = &[(0, 10)];
        assert!(std::panic::catch_unwind(|| compare(&[(5, 20)], early)).is_err());
        // Here both searches stop at the first table's own boundaries.
        assert_eq!(compare(&[(5, 20), (6, 1)], early), LeverageChange::Mixed);
        assert_eq!(compare(&[], &[]), LeverageChange::NeverHigher);
    }
}
