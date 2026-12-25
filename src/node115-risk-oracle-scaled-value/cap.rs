//! RE-007, Linux x86-64 #115, a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! Per-asset decision only. The caller has resolved the asset and book.
#![forbid(unsafe_code)]

#[path = "main.rs"]
pub mod oracle;

use oracle::{scaled_value, ValueBook};

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    UpperBound,
    LowerBound,
    HalfCurrent,
}

/// Model the branches around the indirect calls at 0x55bbddd and 0x55bc86d.
/// None bypasses the lookup. A present cap fits in i64 after the unsigned gates.
pub fn check_cap(book: &ValueBook, asset: u64, cap: Option<u64>) -> Result<(), Rejection> {
    let Some(cap) = cap else { return Ok(()) };
    if cap >= 0x0ccc_cccc_cccc_cccc {
        return Err(Rejection::UpperBound);
    }
    if cap < 1_000_000 {
        return Err(Rejection::LowerBound);
    }
    let current = scaled_value(book, asset).ok_or(Rejection::HalfCurrent)?;
    // Even the rounded i64 endpoints fall inside the caller's conversion guards
    // after multiplication. The final conversion truncates toward zero.
    let limit = (current as f64 * 0.5) as i64;
    if (cap as i64) < limit {
        return Err(Rejection::HalfCurrent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oracle::{AssetRow, SmallMap};
    use std::collections::VecDeque;

    fn book(values: SmallMap<u64, i64>, factor: i64) -> ValueBook {
        ValueBook {
            head: [0; 0xf0],
            values,
            mid: [0; 0x38],
            rows: vec![AssetRow {
                f00: [0; 4],
                factor,
                f28: [0; 7],
            }],
        }
    }

    #[test]
    fn gates_before_indexing() {
        let b = book(SmallMap::Large(Default::default()), 1);
        assert_eq!(check_cap(&b, 1, None), Ok(()));
        assert_eq!(check_cap(&b, 1, Some(999_999)), Err(Rejection::LowerBound));
        assert_eq!(check_cap(&b, 1, Some(u64::MAX)), Err(Rejection::UpperBound));
        let bound = u64::MAX / 20;
        assert_eq!(check_cap(&b, 1, Some(bound)), Err(Rejection::UpperBound));
        assert_eq!(check_cap(&b, 0, Some(bound - 1)), Ok(()));
        assert!(std::panic::catch_unwind(|| check_cap(&b, 1, Some(1_000_000))).is_err());
    }

    #[test]
    fn wrap_and_tree_same_local_row() {
        let mut ring = VecDeque::with_capacity(4);
        ring.push_back((0, 0));
        ring.push_back((0, 0));
        ring.push_back((0, -1));
        ring.pop_front();
        ring.pop_front();
        ring.push_back((10_000, 2_000_003));
        ring.push_back((20_000, (1 << 53) + 3));
        assert_eq!(ring.as_slices().1.len(), 1);
        let mut tree = (1..100)
            .map(|k| (k, 0))
            .collect::<std::collections::BTreeMap<_, _>>();
        tree.extend(ring.iter().copied());
        for values in [SmallMap::Small(ring), SmallMap::Large(tree)] {
            let b = book(values, 1);
            for (asset, limit) in [(10_000, 1_000_001), (20_000, (1 << 52) + 2)] {
                assert_eq!(
                    check_cap(&b, asset, Some(limit - 1)),
                    Err(Rejection::HalfCurrent)
                );
                assert_eq!(check_cap(&b, asset, Some(limit)), Ok(()));
            }
            assert_eq!(check_cap(&b, 0, Some(1_000_000)), Ok(()));
            assert_eq!(check_cap(&b, 30_000, Some(1_000_000)), Ok(()));
        }
    }

    #[test]
    fn failed_product_is_not_a_zero_limit() {
        let mut b = book(SmallMap::Large([(0, i64::MIN)].into()), 1);
        assert_eq!(check_cap(&b, 0, Some(1_000_000)), Ok(()));
        b.rows[0].factor = 2;
        assert_eq!(
            check_cap(&b, 0, Some(1_000_000)),
            Err(Rejection::HalfCurrent)
        );
        b.rows[0].factor = -1;
        assert_eq!(
            check_cap(&b, 10_000, Some(1_000_000)),
            Err(Rejection::HalfCurrent)
        );
    }
}
