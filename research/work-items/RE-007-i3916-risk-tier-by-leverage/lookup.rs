//! RE-007, node #115, 0x38b4f80. Reuse the borrowed first-tier layout.
#![forbid(unsafe_code)]

#[path = "../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;

use margin_tiers::{TierRow, TierTable};

impl<'a> TierTable<'a> {
    /// Return the highest lower bound whose row admits this leverage.
    /// The caller at 0x447ff87 handles None, including an empty table.
    pub fn tier_by_leverage(&self, requested: u32) -> Option<&'a TierRow> {
        let mut rows = self.tiers.entries();
        while let Some((_, tier)) = rows.next_back() {
            if u32::from(tier.leverage.get()) >= requested {
                return Some(tier);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use margin_tiers::TierStorage;
    use std::{collections::VecDeque, num::NonZeroU8, ptr};

    fn entry(key: u64, limit: u8) -> (u64, TierRow) {
        (
            key,
            TierRow {
                prefix: [0; 2],
                deduction: key,
                leverage: NonZeroU8::new(limit).unwrap(),
            },
        )
    }

    fn table(tiers: &TierStorage) -> TierTable<'_> {
        TierTable {
            prefix: [0; 2],
            tiers,
        }
    }

    #[test]
    fn production_and_comparison_return_the_same_borrowed_row() {
        for tiers in [
            TierStorage::Flat((0..1024).map(|i| entry(i, (i % 255 + 1) as u8)).collect()),
            TierStorage::Tree((0..1024).map(|i| entry(i, (i % 255 + 1) as u8)).collect()),
            TierStorage::Flat(Default::default()),
            TierStorage::Tree(Default::default()),
        ] {
            let table = table(&tiers);
            for request in (0..=256).chain([u32::MAX]) {
                let expected = table.tier_by_leverage(request).map(std::ptr::from_ref);
                let actual = table.tier_for_leverage(request).map(std::ptr::from_ref);
                assert_eq!(actual, expected, "request {request}");
            }
        }
    }

    #[test]
    fn both_empty_representations_return_none() {
        for tiers in [
            TierStorage::Flat(Default::default()),
            TierStorage::Tree(Default::default()),
        ] {
            assert!(table(&tiers).tier_by_leverage(0).is_none());
        }
    }

    #[test]
    fn wrapped_deque_preserves_reverse_order_and_unsigned_width() {
        let mut rows: VecDeque<_> = (0..5).map(|i| entry(i, 255)).collect();
        rows.pop_front();
        rows.pop_front();
        rows[1] = entry(3, 128);
        rows[2] = entry(4, 127);
        rows.push_back(entry(5, 128));
        rows.push_back(entry(u64::MAX, 1));
        assert_eq!(rows.as_slices().1.len(), 2);
        let tiers = TierStorage::Flat(rows);
        let TierStorage::Flat(rows) = &tiers else {
            unreachable!()
        };
        for (request, index) in [(0, 4), (1, 4), (2, 3), (128, 3), (129, 0), (255, 0)] {
            let selected = table(&tiers).tier_by_leverage(request).unwrap();
            assert!(ptr::eq(selected, &rows[index].1));
        }
        for request in [256, u32::MAX] {
            assert!(table(&tiers).tier_by_leverage(request).is_none());
        }
    }

    #[test]
    fn tree_crosses_internal_edges_and_returns_the_stored_row() {
        let tiers = TierStorage::Tree(
            (0..1024)
                .rev()
                .map(|key| {
                    entry(
                        key,
                        match key {
                            0 => 255,
                            511 => 128,
                            _ => 1,
                        },
                    )
                })
                .collect(),
        );
        let TierStorage::Tree(rows) = &tiers else {
            unreachable!()
        };
        for (request, key) in [(1, 1023), (128, 511), (255, 0)] {
            let selected = table(&tiers).tier_by_leverage(request).unwrap();
            assert!(ptr::eq(selected, &rows[&key]));
        }
        assert!(table(&tiers).tier_by_leverage(256).is_none());
    }
}
