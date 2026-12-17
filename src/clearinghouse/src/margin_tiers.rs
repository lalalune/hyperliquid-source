//! Borrowed margin-table view for the #115 lookup at 0x38b4e20.
//! The unobserved words preserve offsets only. These Rust containers are
//! constructed locally, never deserialized from native pointers.

use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::num::NonZeroU8;

/// The consumers at 0x38b5592 and 0x38b53eb use offsets 24 and 16.
#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct TierRow {
    pub prefix: [u64; 2],
    pub deduction: u64,
    pub leverage: NonZeroU8,
}

/// The deque is ordered by increasing lower bound in logical index order.
pub enum TierStorage {
    Flat(VecDeque<(u64, TierRow)>),
    Tree(BTreeMap<u64, TierRow>),
}

#[repr(C)]
pub struct TierTable<'a> {
    pub prefix: [u64; 2],
    pub tiers: &'a TierStorage,
}

#[derive(Clone)]
pub(crate) enum Entries<'a> {
    Flat(vec_deque::Iter<'a, (u64, TierRow)>),
    Tree(btree_map::Iter<'a, u64, TierRow>),
}

impl<'a> Iterator for Entries<'a> {
    type Item = (&'a u64, &'a TierRow);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Flat(entries) => entries.next().map(|(key, row)| (key, row)),
            Self::Tree(entries) => entries.next(),
        }
    }
}

impl DoubleEndedIterator for Entries<'_> {
    #[inline(always)]
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Flat(entries) => entries.next_back().map(|(key, row)| (key, row)),
            Self::Tree(entries) => entries.next_back(),
        }
    }
}

impl TierStorage {
    pub(crate) fn entries(&self) -> Entries<'_> {
        match self {
            TierStorage::Flat(deque) => Entries::Flat(deque.iter()),
            TierStorage::Tree(tree) => Entries::Tree(tree.iter()),
        }
    }
}

impl<'a> TierTable<'a> {
    /// Node #115 0x38b4f80: last tier in key order whose leverage permits
    /// the requested u32. A miss returns None; caller fallback is separate.
    /// Neither monotonic leverage nor a nonempty table is required here.
    #[inline(never)]
    pub fn tier_for_leverage(&self, requested: u32) -> Option<&'a TierRow> {
        let mut rows = self.tiers.entries();
        while let Some((_, tier)) = rows.next_back() {
            if u32::from(tier.leverage.get()) >= requested {
                return Some(tier);
            }
        }
        None
    }

    /// Returns the stored value by reference. An empty table panics at the
    /// equivalent of margin_table.rs:139:57, before any leverage arithmetic.
    pub fn first_tier(&self) -> &'a TierRow {
        self.tiers.entries().next().unwrap().1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key: u64) -> (u64, TierRow) {
        (
            key,
            TierRow {
                prefix: [key, !key],
                deduction: key,
                leverage: NonZeroU8::new(7).unwrap(),
            },
        )
    }

    fn first(tiers: &TierStorage) -> &TierRow {
        TierTable {
            prefix: [3, 5],
            tiers,
        }
        .first_tier()
    }

    #[test]
    fn native_offsets() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(TierTable, tiers), 16);
        assert_eq!(offset_of!(TierRow, deduction), 16);
        assert_eq!(offset_of!(TierRow, leverage), 24);
        assert_eq!(size_of::<TierRow>(), 32);
        assert_eq!(size_of::<(u64, TierRow)>(), 40);
    }

    #[test]
    fn wrapped_front_is_borrowed_in_place() {
        let mut d: VecDeque<_> = (0..4).map(entry).collect();
        d.pop_front();
        d.pop_front();
        d.extend([entry(4), entry(u64::MAX)]);
        assert!(!d.as_slices().1.is_empty());
        let storage = TierStorage::Flat(d);
        let TierStorage::Flat(d) = &storage else {
            unreachable!()
        };
        assert!(std::ptr::eq(first(&storage), &d[0].1));
        assert_eq!(first(&storage).deduction, 2);
    }

    #[test]
    fn leftmost_value_in_leaf_and_internal_trees() {
        for count in [1, 512] {
            let storage = TierStorage::Tree((0..count).rev().map(entry).collect());
            let TierStorage::Tree(tree) = &storage else {
                unreachable!()
            };
            assert!(std::ptr::eq(first(&storage), &tree[&0]));
        }
    }

    #[test]
    fn empty_variants_fail_at_lookup() {
        for storage in [
            TierStorage::Flat(VecDeque::new()),
            TierStorage::Tree(BTreeMap::new()),
        ] {
            assert!(std::panic::catch_unwind(|| first(&storage)).is_err());
        }
    }
}
