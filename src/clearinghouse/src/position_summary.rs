//! Native position summary at #115 0x448b800. This view consumes locally
//! constructed positions and the borrowed table store, never native pointers.
use crate::margin_resolver::{resolve, Resolved, Store};
use crate::margin_tiers::{TierRow, TierStorage};
use crate::margin_user_state::MarginRequirement;
use std::collections::{btree_map, vec_deque};
use std::num::{NonZeroU32, NonZeroU8};
use std::ops::Bound::{self, Excluded, Included, Unbounded};

/// Copied whole (64 bytes, four xmm moves) by the available-margin caller at 0x3beb88e.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Position {
    pub mode: u32,
    pub leverage: NonZeroU32,
    pub balance: i64,
    pub size: i64,
    pub unknown: [u64; 4],
    pub table_id: u32,
}

/// The first two words mean signed notional and requirement for cross,
/// account value and its positive part for isolated. The third is |notional|.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Figures(pub i64, pub u64, pub u64);

/// The two isolated-only words follow Figures in the compiled result.
/// Reduced alignment models this layout on the pinned compiler only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, packed(4))]
pub struct IsolatedDetails {
    pub balance: i64,
    pub requirement: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Summary {
    Cross(Figures),
    Isolated(IsolatedDetails, Figures),
}

// The target reports via 0x4524e40. This local diagnostic retains the
// observed kind and caller without assuming the node's logging backend.
#[inline(never)]
#[track_caller]
pub fn report_saturation(kind: u8) {
    eprintln!(
        "margin saturation {kind} at {}",
        std::panic::Location::caller()
    );
}

// The two consumers request (Unbounded, Included(notional)) from
// 0x3cd80d0. Its tags 0, 1, 2 distinguish invalid bounds, deque and tree.
enum TierRange<'a> {
    Empty,
    Flat(vec_deque::Iter<'a, (u64, TierRow)>),
    Tree(btree_map::Range<'a, u64, TierRow>),
}

#[inline(never)]
fn tier_range(rows: &TierStorage, bounds: (Bound<u64>, Bound<u64>)) -> TierRange<'_> {
    let (lower, upper) = bounds;
    match (lower, upper) {
        (Excluded(i), Excluded(j)) if i >= j => return TierRange::Empty,
        (Included(i) | Excluded(i), Included(j) | Excluded(j)) if i > j => return TierRange::Empty,
        _ => (),
    }
    match rows {
        TierStorage::Tree(t) => TierRange::Tree(t.range(bounds)),
        TierStorage::Flat(d) => {
            let start = match lower {
                Included(i) => d.partition_point(|(k, _)| *k < i),
                Excluded(i) => d.partition_point(|(k, _)| *k <= i),
                Unbounded => 0,
            };
            let end = match upper {
                Included(i) => d.partition_point(|(k, _)| *k <= i),
                Excluded(i) => d.partition_point(|(k, _)| *k < i),
                Unbounded => d.len(),
            };
            TierRange::Flat(d.range(start..end))
        }
    }
}

impl<'a> Iterator for TierRange<'a> {
    type Item = (&'a u64, &'a TierRow);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Flat(entries) => entries.next().map(|(key, row)| (key, row)),
            Self::Tree(entries) => entries.next(),
        }
    }
}

impl DoubleEndedIterator for TierRange<'_> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Flat(entries) => entries.next_back().map(|(key, row)| (key, row)),
            Self::Tree(entries) => entries.next_back(),
        }
    }
}

// Moving the named range into the adapter retains the deque's span swap
// when the comparison closures at 0x37c1b60 repeat this lookup.
#[inline(always)]
pub(crate) fn tier<'a>(table: &Resolved<'a>, n: u64) -> &'a TierRow {
    let covered = tier_range(table.tiers, (Unbounded, Included(n)));
    covered.rev().next().unwrap().1
}

fn subtract(base: u64, deduction: u64) -> u64 {
    base.checked_sub(deduction).unwrap_or_else(|| {
        report_saturation(0);
        0
    })
}

#[inline(never)]
pub fn maintenance(table: &Resolved<'_>, n: u64) -> u64 {
    let row = tier(table, n);
    subtract(n / (2 * u64::from(row.leverage.get())), row.deduction)
}

// At 0x38b53fb the product saturates silently. Only the subsequent
// subtraction reports underflow, then the denominator reads leverage again.
fn backstop_numerator(doubled: u64, row: &TierRow) -> u64 {
    let factor = 4 * u64::from(row.leverage.get());
    subtract(doubled, factor.saturating_mul(row.deduction))
}

#[inline(never)]
pub fn backstop(table: &Resolved<'_>, n: u64) -> u64 {
    let row = tier(table, n);
    let doubled = n.checked_mul(2).unwrap_or_else(|| {
        report_saturation(0);
        u64::MAX
    });
    backstop_numerator(doubled, row) / (6 * u64::from(row.leverage.get()))
}

/// The caller must supply nonzero leverage and a covering margin tier
/// for either table-based mode. Invalid prices and product overflow panic.
pub fn summary(
    p: &Position,
    price: i64,
    req: MarginRequirement,
    cap: NonZeroU8,
    store: &Store,
) -> Summary {
    let signed = if price < 0 {
        None
    } else {
        price.checked_mul(p.size)
    }
    .unwrap();
    let n = signed.unsigned_abs();
    let requirement = match req {
        MarginRequirement::Zero => 0,
        MarginRequirement::Initial => n / u64::from(p.leverage.get()),
        MarginRequirement::Maintenance => maintenance(&resolve(store, p.table_id), n),
        MarginRequirement::Backstop => backstop(&resolve(store, p.table_id), n),
        MarginRequirement::InitialCapped => {
            n / u64::from(p.leverage.get().min(u32::from(cap.get())))
        }
    };
    if p.mode == 1 {
        let balance = p.balance;
        let value = signed.checked_add(balance).unwrap_or_else(|| {
            report_saturation(0);
            signed.saturating_add(balance)
        });
        Summary::Isolated(
            IsolatedDetails {
                balance,
                requirement,
            },
            Figures(value, value.max(0) as u64, n),
        )
    } else {
        Summary::Cross(Figures(signed, requirement, n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::margin_resolver::{CustomTables, StoredTable};
    use MarginRequirement::*;

    fn store() -> Store {
        Store {
            prefix: [0; 6],
            custom: CustomTables::Tree(Default::default()),
            unknown: 0,
            default_metadata: 0,
        }
    }

    fn pos() -> Position {
        Position {
            mode: 0,
            leverage: NonZeroU32::new(8).unwrap(),
            balance: 100,
            size: -3,
            unknown: [0; 4],
            table_id: 5,
        }
    }

    fn run(p: &Position, price: i64, req: MarginRequirement) -> Summary {
        summary(p, price, req, NonZeroU8::new(3).unwrap(), &store())
    }

    #[test]
    fn native_offsets_and_five_requirements() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Position, leverage), 4);
        assert_eq!(offset_of!(Position, balance), 8);
        assert_eq!(offset_of!(Position, size), 16);
        assert_eq!(offset_of!(Position, table_id), 56);
        assert_eq!(size_of::<Summary>(), 48);
        for (req, expected) in [
            (Zero, 0),
            (Initial, 15),
            (Maintenance, 12),
            (Backstop, 8),
            (InitialCapped, 41),
        ] {
            let mut p = pos();
            assert_eq!(
                run(&p, 41, req),
                Summary::Cross(Figures(-123, expected, 123))
            );
            p.mode = 1;
            assert_eq!(
                run(&p, 41, req),
                Summary::Isolated(
                    IsolatedDetails {
                        balance: 100,
                        requirement: expected
                    },
                    Figures(-23, 0, 123)
                )
            );
        }
    }

    #[test]
    fn signed_endpoints_and_wide_division() {
        for (size, balance) in [(i64::MAX, 1), (i64::MIN, -1)] {
            let p = Position {
                mode: 1,
                size,
                balance,
                ..pos()
            };
            let n = size.unsigned_abs();
            assert_eq!(
                run(&p, 1, Initial),
                Summary::Isolated(
                    IsolatedDetails {
                        balance,
                        requirement: n / 8
                    },
                    Figures(size, size.max(0) as u64, n)
                )
            );
        }
        let p = Position {
            size: i64::MIN,
            ..pos()
        };
        assert_eq!(
            run(&p, 1, Backstop),
            Summary::Cross(Figures(i64::MIN, u64::MAX / 30, 1 << 63))
        );
    }

    #[test]
    fn custom_inclusive_tiers_and_saturated_deduction() {
        let row = |deduction| TierRow {
            prefix: [0; 2],
            deduction,
            leverage: NonZeroU8::new(2).unwrap(),
        };
        let rows = || [(0, row(0)), (100, row(5)), (200, row(u64::MAX))];
        for tiers in [
            TierStorage::Flat(rows().into()),
            TierStorage::Tree(rows().into()),
        ] {
            let mut s = store();
            s.custom = CustomTables::Tree(
                [(
                    50,
                    StoredTable {
                        name: String::new(),
                        tiers,
                        metadata: 0,
                    },
                )]
                .into(),
            );
            let p = Position {
                table_id: 50,
                size: 1,
                ..pos()
            };
            for (price, m, b) in [(99, 24, 16), (100, 20, 13), (200, 0, 0)] {
                for (req, required) in [(Maintenance, m), (Backstop, b)] {
                    assert_eq!(
                        summary(&p, price, req, NonZeroU8::MIN, &s),
                        Summary::Cross(Figures(price, required, price as u64))
                    );
                }
            }
        }
    }

    #[test]
    fn predecessor_across_wrap_and_tree_separators() {
        let entry = |key| {
            (
                key,
                TierRow {
                    prefix: [0; 2],
                    deduction: key,
                    leverage: NonZeroU8::MIN,
                },
            )
        };
        let mut deque: std::collections::VecDeque<_> = (0..256).map(entry).collect();
        deque.drain(..128);
        deque.extend((256..384).map(entry));
        assert!(!deque.as_slices().1.is_empty());
        for rows in [
            TierStorage::Flat(deque),
            TierStorage::Tree((128..384).map(entry).collect()),
        ] {
            let table = Resolved {
                name: "",
                tiers: &rows,
                metadata: 0,
            };
            assert!(std::panic::catch_unwind(|| maintenance(&table, 127)).is_err());
            for n in 128..384 {
                assert_eq!(tier(&table, n).deduction, n);
            }
            assert_eq!(tier(&table, u64::MAX).deduction, 383);
            for bounds in [
                (Excluded(200), Excluded(200)),
                (Included(205), Included(200)),
            ] {
                assert!(matches!(tier_range(&rows, bounds), TierRange::Empty));
            }
        }
    }

    #[test]
    fn backstop_rounds_once_and_clamps_doubling() {
        let rows = TierStorage::Flat(
            [(
                0,
                TierRow {
                    prefix: [0; 2],
                    deduction: 0,
                    leverage: NonZeroU8::MIN,
                },
            )]
            .into(),
        );
        let table = Resolved {
            name: "",
            tiers: &rows,
            metadata: 0,
        };
        assert_eq!(maintenance(&table, 3), 1);
        assert_eq!(backstop(&table, 3), 1);
        assert_eq!(backstop(&table, (1 << 63) - 1), (u64::MAX - 1) / 6);
        assert_eq!(backstop(&table, 1 << 63), u64::MAX / 6);
        assert_eq!(backstop(&table, u64::MAX), u64::MAX / 6);
    }

    #[test]
    fn invalid_product_precedes_zero_arm() {
        for price in [-1, i64::MAX] {
            assert!(std::panic::catch_unwind(|| run(&pos(), price, Zero)).is_err());
        }
        let p = Position {
            table_id: 0,
            ..pos()
        };
        assert_eq!(run(&p, 0, Zero), Summary::Cross(Figures(0, 0, 0)));
        assert!(std::panic::catch_unwind(|| run(&p, 0, Maintenance)).is_err());
    }
}
