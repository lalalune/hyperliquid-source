// SPDX-License-Identifier: MIT
//! RE-007, Linux x86-64 node #115. Form margin rows in snapshot order.
#![forbid(unsafe_code)]

use std::num::NonZeroU8;

#[repr(C)]
pub struct Tier {
    pub lower: u64,
    pub deduction: u64,
    pub leverage: NonZeroU8,
}

#[repr(C)]
pub struct Value {
    pub upper: Option<u64>,
    pub deduction: u64,
    pub leverage: NonZeroU8,
}

/// Link the next input bound before the map sorts or removes duplicates.
/// The extra None lets zip emit a final row with no upper bound.
pub fn pairs(rows: &[Tier]) -> Vec<(u64, Value)> {
    let next = rows.iter().skip(1).map(Some).chain(std::iter::once(None));
    rows.iter()
        .zip(next)
        .map(|(row, successor)| {
            (
                row.lower,
                Value {
                    upper: successor.map(|t| t.lower),
                    deduction: row.deduction,
                    leverage: row.leverage,
                },
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tier(lower: u64, deduction: u64, leverage: u8) -> Tier {
        Tier {
            lower,
            deduction,
            leverage: NonZeroU8::new(leverage).unwrap(),
        }
    }

    #[test]
    fn strides_and_offsets() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Tier>(), 24);
        assert_eq!(offset_of!(Tier, leverage), 16);
        assert_eq!(size_of::<(u64, Value)>(), 40);
        assert_eq!(offset_of!((u64, Value), 1), 8);
        assert_eq!(offset_of!(Value, deduction), 16);
        assert_eq!(offset_of!(Value, leverage), 24);
    }

    #[test]
    fn terminal_and_empty() {
        assert!(pairs(&[]).is_empty());
        let result = pairs(&[tier(5, 7, 3)]);
        assert_eq!(result.len(), 1);
        assert_eq!(
            (result[0].0, result[0].1.upper, result[0].1.deduction),
            (5, None, 7)
        );
    }

    #[test]
    fn input_order_including_zero_and_equal_successors() {
        let result = pairs(&[tier(100, 1, 10), tier(0, 2, 20), tier(0, u64::MAX, 255)]);
        let rows: Vec<_> = result
            .iter()
            .map(|(lo, v)| (*lo, v.upper, v.deduction, v.leverage.get()))
            .collect();
        assert_eq!(
            rows,
            [
                (100, Some(0), 1, 10),
                (0, Some(0), 2, 20),
                (0, None, u64::MAX, 255)
            ]
        );
    }
}
